//! Hardened, zero-dependency, bounded XML 1.0 parser and escaper for WS-Man SOAP 1.2 and
//! `[MS-PSRP]` CLIXML payloads.
//!
//! Security invariants enforced unconditionally:
//! - Rejects `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`, and any markup
//!   declaration (`<!` other than strictly bounded comments `<!-- ... -->` without `--` inside).
//! - Rejects CDATA sections (`<![CDATA[`) and unexpected processing instructions (`<?...?>` other
//!   than a single leading UTF-8 `<?xml ...?>` declaration).
//! - Rejects unknown named entity references (admitting only the 5 predefined XML 1.0 entities
//!   `&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;` and strictly bounded numeric character references
//!   whose decoded scalar is legal in XML 1.0).
//! - Enforces hard ceilings on input byte size, nesting depth, element count, attributes per
//!   element, tag/attribute name length, and text payload length.
//! - Rejects duplicate attributes on the same element, mismatched/unclosed tags, illegal XML 1.0
//!   control characters, and non-whitespace trailing content after the root element.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::error::WinRmError;

/// Maximum admitted XML document size in bytes (`1 MiB`).
pub const MAX_XML_BYTES: usize = 1024 * 1024;

/// Maximum admitted element nesting depth.
pub const MAX_XML_DEPTH: usize = 32;

/// Maximum admitted total elements in one XML document.
pub const MAX_XML_ELEMENTS: usize = 4_096;

/// Maximum admitted attributes on a single XML element.
pub const MAX_XML_ATTRS_PER_ELEMENT: usize = 32;

/// Maximum admitted byte length of an element or attribute name (including namespace prefix).
pub const MAX_XML_NAME_BYTES: usize = 128;

/// Maximum admitted byte length of a single decoded text or attribute value.
pub const MAX_XML_TEXT_BYTES: usize = 256 * 1024;

/// Maximum admitted byte length of a single XML namespace URI (`2 KiB`).
pub const MAX_XML_NAMESPACE_URI_BYTES: usize = 2 * 1024;

/// Maximum cumulative byte length of all declared XML namespace URIs (`xmlns` / `xmlns:*`) across
/// a single document (`16 KiB`).
pub const MAX_XML_TOTAL_NAMESPACE_BYTES: usize = 16 * 1024;

/// Maximum cumulative retained storage bytes across all element names, attributes, decoded text,
/// and unique interned namespace URIs in one parsed [`XmlDocument`] (`1 MiB`).
pub const MAX_XML_RETAINED_BYTES: usize = 1024 * 1024;

/// Reserved XML Namespaces 1.0 URI for the `xml:` prefix.
const XML_RESERVED_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Reserved XML Namespaces 1.0 URI for the `xmlns:` prefix.
const XMLNS_RESERVED_NS: &str = "http://www.w3.org/2000/xmlns/";

/// Parsed XML 1.0 document containing a single validated root element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDocument {
    /// Root element of the document.
    pub root: XmlElement,
}

impl XmlDocument {
    /// Compute the total retained string payload bytes stored across the document tree, counting
    /// each shared interned namespace [`Arc<str>`] allocation only once by pointer identity.
    #[must_use]
    pub fn retained_storage_bytes(&self) -> usize {
        let mut seen_ns_ptrs: BTreeSet<usize> = BTreeSet::new();
        let mut stack: Vec<&XmlElement> = vec![&self.root];
        let mut total = 0usize;
        while let Some(elem) = stack.pop() {
            total = total
                .saturating_add(elem.name.len())
                .saturating_add(elem.local_name.len())
                .saturating_add(elem.text.len());
            for (k, v) in &elem.attributes {
                total = total.saturating_add(k.len()).saturating_add(v.len());
            }
            if let Some(ns) = &elem.namespace_uri {
                let ptr_addr = Arc::as_ptr(ns).cast::<u8>() as usize;
                if seen_ns_ptrs.insert(ptr_addr) {
                    total = total.saturating_add(ns.len());
                }
            }
            for child in &elem.children {
                stack.push(child);
            }
        }
        total
    }
}

/// Parsed XML 1.0 element node with resolved XML Namespaces 1.0 identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    /// Raw qualified tag name (for example `s:Envelope` or `ShellId`).
    pub name: String,
    /// Unprefixed local tag name (for example `Envelope` or `ShellId`).
    pub local_name: String,
    /// Shared, interned XML Namespaces 1.0 URI for this element, or `None` if unprefixed with no
    /// active default namespace.
    pub namespace_uri: Option<Arc<str>>,
    /// Validated attributes keyed by raw attribute name (duplicate raw and expanded names rejected
    /// at parse time).
    pub attributes: BTreeMap<String, String>,
    /// Ordered child elements.
    pub children: Vec<Self>,
    /// Concatenated decoded character data directly inside this element.
    pub text: String,
    /// Whether parsing this element's direct body encountered any XML comment (`<!-- ... -->`) or
    /// entity/character reference (`&...;`).
    has_comments_or_refs: bool,
}

impl XmlElement {
    /// Returns `true` iff this element's resolved `(namespace_uri, local_name)` matches
    /// `(Some(ns_uri), local)`.
    #[must_use]
    pub fn has_ns(&self, ns_uri: &str, local: &str) -> bool {
        self.namespace_uri.as_deref() == Some(ns_uri) && self.local_name == local
    }

    /// Return the first direct child matching `(namespace_uri == Some(ns_uri), local_name == local)`.
    #[must_use]
    pub fn child_by_ns(&self, ns_uri: &str, local: &str) -> Option<&Self> {
        self.children.iter().find(|c| c.has_ns(ns_uri, local))
    }

    /// Return all direct children matching `(namespace_uri == Some(ns_uri), local_name == local)`.
    #[must_use]
    pub fn children_by_ns(&self, ns_uri: &str, local: &str) -> Vec<&Self> {
        self.children
            .iter()
            .filter(|c| c.has_ns(ns_uri, local))
            .collect()
    }

    /// Return the first direct child whose `local_name` matches `local`.
    #[must_use]
    pub fn child_by_local(&self, local: &str) -> Option<&Self> {
        self.children.iter().find(|c| c.local_name == local)
    }

    /// Return all direct children whose `local_name` matches `local`.
    #[must_use]
    pub fn children_by_local(&self, local: &str) -> Vec<&Self> {
        self.children
            .iter()
            .filter(|c| c.local_name == local)
            .collect()
    }

    /// Look up an unqualified attribute value by exact attribute name.
    ///
    /// Namespace-prefixed attributes (such as `foo:Name`) are intentionally not matched by an
    /// unqualified lookup.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    /// Return this element's text content iff it contains no child elements, rejecting mixed
    /// content (for example `<a:RelatesTo>uuid:A<x/>B</a:RelatesTo>`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Xml`] if this element contains any child elements.
    pub fn simple_text(&self) -> Result<&str, WinRmError> {
        if !self.children.is_empty() {
            return Err(WinRmError::Xml(
                "unexpected child element inside simple-content XML element",
            ));
        }
        Ok(self.text.as_str())
    }

    /// Return this element's literal text content iff it contains no child elements, no embedded
    /// XML comments (`<!-- ... -->`), and no entity or character references (`&...;`), preventing
    /// multiple distinct XML wire forms from aliasing to the same identifier or Base64 payload.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Xml`] if this element contains child elements, comments, or
    /// entity/character references.
    pub fn strict_simple_text(&self) -> Result<&str, WinRmError> {
        if !self.children.is_empty() {
            return Err(WinRmError::Xml(
                "unexpected child element inside simple-content XML element",
            ));
        }
        if self.has_comments_or_refs {
            return Err(WinRmError::Xml(
                "unexpected XML comment or character/entity reference inside strict simple-content element",
            ));
        }
        Ok(self.text.as_str())
    }
}

/// Returns `true` iff `ch` is a legal XML 1.0 scalar value (`#x9 | #xA | #xD | [#x20-#xD7FF] |
/// [#xE000-#xFFFD] | [#x10000-#x10FFFF]`).
#[must_use]
pub const fn is_valid_xml_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

const fn escape_xml_text_char(ch: char) -> Result<Option<&'static str>, WinRmError> {
    if !is_valid_xml_char(ch) {
        return Err(WinRmError::Xml("illegal XML 1.0 character in text content"));
    }
    Ok(match ch {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '\r' => Some("&#xD;"),
        _ => None,
    })
}

const fn escape_xml_attr_char(ch: char) -> Result<Option<&'static str>, WinRmError> {
    if !is_valid_xml_char(ch) {
        return Err(WinRmError::Xml(
            "illegal XML 1.0 character in attribute value",
        ));
    }
    Ok(match ch {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&apos;"),
        '\r' => Some("&#xD;"),
        '\n' => Some("&#xA;"),
        '\t' => Some("&#x9;"),
        _ => None,
    })
}

/// Escape `raw` for safe placement in XML element text content.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`] if `raw` contains any character illegal in XML 1.0 (such as NUL or
/// C0 control bytes other than TAB/LF/CR).
pub fn escape_xml_text(raw: &str) -> Result<String, WinRmError> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match escape_xml_text_char(ch)? {
            Some(escaped) => out.push_str(escaped),
            None => out.push(ch),
        }
    }
    Ok(out)
}

/// Escape `raw` for safe placement inside a double-quoted XML attribute value.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`] if `raw` contains any character illegal in XML 1.0.
pub fn escape_xml_attr(raw: &str) -> Result<String, WinRmError> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match escape_xml_attr_char(ch)? {
            Some(escaped) => out.push_str(escaped),
            None => out.push(ch),
        }
    }
    Ok(out)
}

/// Parse a bounded, DTD-free XML 1.0 document from raw UTF-8 bytes (stripping at most one
/// optional leading UTF-8 BOM `0xEF 0xBB 0xBF`).
///
/// # Errors
///
/// Returns [`WinRmError::Xml`] if the input exceeds [`MAX_XML_BYTES`], is invalid UTF-8, contains
/// any DTD/ENTITY/CDATA/forbidden processing instruction, violates depth/element/attribute/length
/// limits, or is syntactically malformed.
pub fn parse_document(input: &[u8]) -> Result<XmlDocument, WinRmError> {
    parse_document_with_budget(
        input,
        XmlParseLimits {
            max_bytes: MAX_XML_BYTES,
            max_depth: MAX_XML_DEPTH,
            max_elements: MAX_XML_ELEMENTS,
            max_attrs: MAX_XML_ATTRS_PER_ELEMENT,
            max_name_bytes: MAX_XML_NAME_BYTES,
            max_text_bytes: MAX_XML_TEXT_BYTES,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        },
        true,
    )
}

/// Parse a bounded, DTD-free XML 1.0 document that must NOT carry a leading UTF-8 BOM (used by
/// `[MS-PSRP]` after the message decoder has already stripped at most one optional leading BOM).
pub(crate) fn parse_document_without_bom(input: &[u8]) -> Result<XmlDocument, WinRmError> {
    parse_document_with_budget(
        input,
        XmlParseLimits {
            max_bytes: MAX_XML_BYTES,
            max_depth: MAX_XML_DEPTH,
            max_elements: MAX_XML_ELEMENTS,
            max_attrs: MAX_XML_ATTRS_PER_ELEMENT,
            max_name_bytes: MAX_XML_NAME_BYTES,
            max_text_bytes: MAX_XML_TEXT_BYTES,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        },
        false,
    )
}

/// Parse a bounded, DTD-free WS-Man SOAP 1.2 XML document with explicit envelope byte and single
/// text-node limits derived from the negotiated WS-Man `MaxEnvelopeSize` (keeping CLIXML parsing
/// on the tighter [`MAX_XML_TEXT_BYTES`] ceiling).
pub(crate) fn parse_document_with_text_limit(
    input: &[u8],
    max_bytes: usize,
    max_text_bytes: usize,
) -> Result<XmlDocument, WinRmError> {
    parse_document_with_budget(
        input,
        XmlParseLimits {
            max_bytes,
            max_depth: MAX_XML_DEPTH,
            max_elements: MAX_XML_ELEMENTS,
            max_attrs: MAX_XML_ATTRS_PER_ELEMENT,
            max_name_bytes: MAX_XML_NAME_BYTES,
            max_text_bytes,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        },
        true,
    )
}

#[derive(Clone, Copy)]
pub(crate) struct XmlParseLimits {
    pub(crate) max_bytes: usize,
    pub(crate) max_depth: usize,
    pub(crate) max_elements: usize,
    pub(crate) max_attrs: usize,
    pub(crate) max_name_bytes: usize,
    pub(crate) max_text_bytes: usize,
    pub(crate) max_ns_uri_bytes: usize,
    pub(crate) max_total_ns_bytes: usize,
    pub(crate) max_retained_bytes: usize,
}

/// Validate byte budget, strip an optional single UTF-8 BOM when `allow_bom` is `true`, decode
/// UTF-8, and reject any illegal XML 1.0 control character across the entire input before parsing
/// begins.
pub(crate) fn validate_xml_input_bytes_with_bom_policy(
    input: &[u8],
    max_bytes: usize,
    allow_bom: bool,
) -> Result<&str, WinRmError> {
    if input.len() > max_bytes {
        return Err(WinRmError::Xml("xml document exceeds maximum byte size"));
    }
    let stripped = match (allow_bom, input) {
        (true, [0xEF, 0xBB, 0xBF, rest @ ..]) => {
            if rest.starts_with(&[0xEF, 0xBB, 0xBF]) {
                return Err(WinRmError::Xml("xml document contains duplicate UTF-8 BOM"));
            }
            rest
        }
        (false, [0xEF, 0xBB, 0xBF, ..]) => {
            return Err(WinRmError::Xml(
                "unexpected leading UTF-8 BOM in XML document",
            ));
        }
        _ => input,
    };
    let text = std::str::from_utf8(stripped)
        .map_err(|_| WinRmError::Xml("xml input is not valid UTF-8"))?;
    for ch in text.chars() {
        if !is_valid_xml_char(ch) {
            return Err(WinRmError::Xml(
                "xml input contains illegal XML 1.0 control character",
            ));
        }
    }
    Ok(text)
}

/// Fail-closed root-opening guard rejecting missing `<`, `<!` (`DOCTYPE`, `ENTITY`, `CDATA`),
/// and `<?` processing instructions after any leading XML declaration and comments.
pub(crate) fn validate_xml_root_opening_token(text: &str, pos: usize) -> Result<(), WinRmError> {
    let rest = text.as_bytes().get(pos..).unwrap_or_default();
    if rest.first().copied() != Some(b'<') {
        return Err(WinRmError::Xml("xml document missing root element"));
    }
    if rest.starts_with(b"<!") {
        return Err(WinRmError::Xml(
            "xml declarations, DOCTYPE, ENTITY, and CDATA are forbidden",
        ));
    }
    if rest.starts_with(b"<?") {
        return Err(WinRmError::Xml("unexpected XML processing instruction"));
    }
    Ok(())
}

/// Internal parameterized parser allowing direct unit and Kani testing of tight resource ceilings
/// through the single production parser implementation.
#[cfg(test)]
pub(crate) fn parse_document_with_limits(
    input: &[u8],
    max_bytes: usize,
    max_depth: usize,
    max_elements: usize,
    max_attrs: usize,
    max_name_bytes: usize,
    max_text_bytes: usize,
) -> Result<XmlDocument, WinRmError> {
    parse_document_with_budget(
        input,
        XmlParseLimits {
            max_bytes,
            max_depth,
            max_elements,
            max_attrs,
            max_name_bytes,
            max_text_bytes,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        },
        true,
    )
}

pub(crate) fn parse_document_with_budget(
    input: &[u8],
    limits: XmlParseLimits,
    allow_bom: bool,
) -> Result<XmlDocument, WinRmError> {
    let text = validate_xml_input_bytes_with_bom_policy(input, limits.max_bytes, allow_bom)?;
    let mut parser = XmlParser {
        text,
        pos: 0,
        limits,
        element_count: 0,
        declared_ns_bytes: 0,
        retained_bytes: 0,
        ns_intern: BTreeMap::new(),
        active_ns: BTreeMap::new(),
    };
    if text.as_bytes().starts_with(b"<?xml") {
        parser.parse_xml_decl()?;
    }
    parser.skip_ws_and_comments()?;
    validate_xml_root_opening_token(text, parser.pos)?;
    let root = parser.parse_element(1)?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes().len() {
        return Err(WinRmError::Xml("trailing content after root XML element"));
    }
    Ok(XmlDocument { root })
}

fn split_qualified_name(name: &str) -> (Option<&str>, &str) {
    let bytes = name.as_bytes();
    let mut idx = bytes.len();
    while idx > 0 {
        idx -= 1;
        if bytes[idx] == b':' {
            return (Some(&name[..idx]), &name[idx + 1..]);
        }
    }
    (None, name)
}

fn split_local_name(name: &str) -> &str {
    split_qualified_name(name).1
}

type NamespaceUndoEntry = (String, Option<Arc<str>>);

const fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// XML 1.0 (Fifth Edition) §2.3 `NameStartChar` minus `:` (`NCNameStartChar` per Namespaces in
/// XML 1.0 §3).
const fn is_xml_ncname_start(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x41..=0x5A
            | 0x5F
            | 0x61..=0x7A
            | 0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0x2FF
            | 0x370..=0x37D
            | 0x37F..=0x1FFF
            | 0x200C..=0x200D
            | 0x2070..=0x218F
            | 0x2C00..=0x2FEF
            | 0x3001..=0xD7FF
            | 0xF900..=0xFDCF
            | 0xFDF0..=0xFFFD
            | 0x10000..=0xEFFFF
    )
}

/// XML 1.0 (Fifth Edition) §2.3 `NameChar` minus `:` (`NCNameChar` per Namespaces in XML 1.0 §3).
const fn is_xml_ncname_char(ch: char) -> bool {
    if is_xml_ncname_start(ch) {
        return true;
    }
    let cp = ch as u32;
    matches!(
        cp,
        0x2D | 0x2E | 0x30..=0x39 | 0xB7 | 0x0300..=0x036F | 0x203F..=0x2040
    )
}

struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
    limits: XmlParseLimits,
    element_count: usize,
    declared_ns_bytes: usize,
    retained_bytes: usize,
    ns_intern: BTreeMap<String, Arc<str>>,
    active_ns: BTreeMap<String, Arc<str>>,
}

impl<'a> XmlParser<'a> {
    fn bytes(&self) -> &'a [u8] {
        self.text.as_bytes()
    }

    fn active_ns_get(&self, prefix: &str) -> Option<&Arc<str>> {
        self.active_ns.get(prefix)
    }

    fn active_ns_set(&mut self, prefix: String, uri: Arc<str>) -> Option<Arc<str>> {
        self.active_ns.insert(prefix, uri)
    }

    fn active_ns_remove(&mut self, prefix: &str) -> Option<Arc<str>> {
        self.active_ns.remove(prefix)
    }

    fn charge_retained_bytes(&mut self, added: usize) -> Result<(), WinRmError> {
        let next = self.retained_bytes.saturating_add(added);
        if next > self.limits.max_retained_bytes {
            return Err(WinRmError::Xml(
                "XML retained storage exceeds maximum byte budget",
            ));
        }
        self.retained_bytes = next;
        Ok(())
    }

    fn intern_ns_uri(&mut self, uri: &str, count_declared: bool) -> Result<Arc<str>, WinRmError> {
        if count_declared {
            if uri.len() > self.limits.max_ns_uri_bytes {
                return Err(WinRmError::Xml(
                    "XML namespace URI exceeds maximum byte length",
                ));
            }
            let next_declared = self.declared_ns_bytes.saturating_add(uri.len());
            if next_declared > self.limits.max_total_ns_bytes {
                return Err(WinRmError::Xml(
                    "XML total declared namespace bytes exceed maximum limit",
                ));
            }
            self.declared_ns_bytes = next_declared;
        }
        if let Some(existing) = self.ns_intern.get(uri) {
            return Ok(Arc::clone(existing));
        }
        self.charge_retained_bytes(uri.len())?;
        let shared: Arc<str> = Arc::from(uri);
        self.ns_intern.insert(uri.to_owned(), Arc::clone(&shared));
        Ok(shared)
    }

    fn resolve_element_namespace(
        &mut self,
        elem_name: &str,
    ) -> Result<Option<Arc<str>>, WinRmError> {
        let (elem_prefix, _) = split_qualified_name(elem_name);
        match elem_prefix {
            Some("xmlns") => Err(WinRmError::Xml(
                "element name cannot use reserved `xmlns` prefix",
            )),
            Some("xml") => Ok(Some(self.intern_ns_uri(XML_RESERVED_NS, false)?)),
            Some(prefix) => {
                let uri = self
                    .active_ns_get(prefix)
                    .ok_or(WinRmError::Xml("unbound XML namespace prefix on element"))?;
                Ok(Some(Arc::clone(uri)))
            }
            None => Ok(self.active_ns_get("").map(Arc::clone)),
        }
    }

    fn push_namespace_scope(
        &mut self,
        elem_name: &str,
        attributes: &BTreeMap<String, String>,
    ) -> Result<(Option<Arc<str>>, Vec<NamespaceUndoEntry>), WinRmError> {
        let mut undo: Vec<NamespaceUndoEntry> = Vec::new();
        match self.apply_namespace_scope_inner(elem_name, attributes, &mut undo) {
            Ok(ns) => Ok((ns, undo)),
            Err(err) => {
                self.pop_namespace_scope(undo);
                Err(err)
            }
        }
    }

    fn apply_namespace_scope_inner(
        &mut self,
        elem_name: &str,
        attributes: &BTreeMap<String, String>,
        undo: &mut Vec<NamespaceUndoEntry>,
    ) -> Result<Option<Arc<str>>, WinRmError> {
        // 1. Apply XML Namespaces 1.0 `xmlns` and `xmlns:<prefix>` bindings declared on this
        //    element into the scoped table without cloning the full inherited map.
        for (attr_name, attr_val) in attributes {
            if attr_name == "xmlns" {
                if attr_val == XML_RESERVED_NS || attr_val == XMLNS_RESERVED_NS {
                    return Err(WinRmError::Xml(
                        "default XML namespace cannot bind reserved xml/xmlns URI",
                    ));
                }
                let prev = if attr_val.is_empty() {
                    self.active_ns_remove("")
                } else {
                    let shared = self.intern_ns_uri(attr_val, true)?;
                    self.active_ns_set(String::new(), shared)
                };
                undo.push((String::new(), prev));
            } else if let Some(prefix) = attr_name.strip_prefix("xmlns:") {
                if prefix == "xmlns" {
                    return Err(WinRmError::Xml("cannot declare reserved `xmlns` prefix"));
                }
                if attr_val.is_empty() {
                    return Err(WinRmError::Xml(
                        "XML Namespaces 1.0 forbids undeclaring prefixed namespaces",
                    ));
                }
                if prefix == "xml" {
                    if attr_val != XML_RESERVED_NS {
                        return Err(WinRmError::Xml(
                            "`xml` prefix may only bind to the reserved XML namespace URI",
                        ));
                    }
                } else if attr_val == XML_RESERVED_NS || attr_val == XMLNS_RESERVED_NS {
                    return Err(WinRmError::Xml(
                        "reserved xml/xmlns namespace URI cannot be bound to custom prefix",
                    ));
                }
                let shared = self.intern_ns_uri(attr_val, true)?;
                let prev = self.active_ns_set(prefix.to_owned(), shared);
                undo.push((prefix.to_owned(), prev));
            }
        }

        // 2. Resolve the element's own namespace URI by sharing the interned `Arc<str>`.
        let namespace_uri = self.resolve_element_namespace(elem_name)?;

        // 3. Validate all non-xmlns attributes for bound prefixes and unique expanded (ns, local)
        //    keys.
        let mut expanded_attrs: Vec<(Option<&str>, &str)> = Vec::with_capacity(attributes.len());
        for attr_name in attributes.keys() {
            if attr_name == "xmlns" || attr_name.starts_with("xmlns:") {
                continue;
            }
            let (attr_prefix, attr_local) = split_qualified_name(attr_name);
            let attr_ns = match attr_prefix {
                Some("xml") => Some(XML_RESERVED_NS),
                Some(prefix) => {
                    let uri = self
                        .active_ns_get(prefix)
                        .ok_or(WinRmError::Xml("unbound XML namespace prefix on attribute"))?;
                    Some(uri.as_ref())
                }
                None => None,
            };
            if expanded_attrs.contains(&(attr_ns, attr_local)) {
                return Err(WinRmError::Xml(
                    "duplicate expanded attribute on XML element",
                ));
            }
            expanded_attrs.push((attr_ns, attr_local));
        }

        Ok(namespace_uri)
    }

    fn pop_namespace_scope(&mut self, undo: Vec<NamespaceUndoEntry>) {
        for (prefix, prev) in undo.into_iter().rev() {
            match prev {
                Some(uri) => {
                    self.active_ns_set(prefix, uri);
                }
                None => {
                    self.active_ns_remove(&prefix);
                }
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn starts_with(&self, prefix: &[u8]) -> bool {
        let bytes = self.bytes();
        if self.pos.saturating_add(prefix.len()) > bytes.len() {
            return false;
        }
        for (offset, &expected) in prefix.iter().enumerate() {
            if bytes[self.pos + offset] != expected {
                return false;
            }
        }
        true
    }

    fn skip_ws(&mut self) {
        let rest = &self.bytes()[self.pos..];
        let ws_len = rest.iter().take_while(|&&b| is_xml_ws(b)).count();
        self.pos += ws_len;
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), WinRmError> {
        loop {
            self.skip_ws();
            if self.starts_with(b"<!--") {
                self.pos += 4;
                self.skip_comment_body()?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_comment_body(&mut self) -> Result<(), WinRmError> {
        let rest = &self.bytes()[self.pos..];
        let Some(end_rel) = rest.windows(3).position(|w| w == b"-->") else {
            return Err(WinRmError::Xml("unterminated XML comment"));
        };
        let body = &rest[..end_rel];
        if body.windows(2).any(|w| w == b"--") || body.ends_with(b"-") {
            return Err(WinRmError::Xml("malformed XML comment containing `--`"));
        }
        let end_offset = end_rel
            .checked_add(3)
            .ok_or(WinRmError::Xml("XML comment position overflow"))?;
        self.pos = self
            .pos
            .checked_add(end_offset)
            .ok_or(WinRmError::Xml("XML comment position overflow"))?;
        Ok(())
    }

    fn parse_xml_decl(&mut self) -> Result<(), WinRmError> {
        self.pos += 5;
        let Some(next) = self.peek() else {
            return Err(WinRmError::Xml("unterminated XML declaration"));
        };
        if !is_xml_ws(next) {
            return Err(WinRmError::Xml("unexpected XML processing instruction"));
        }
        let rest = &self.bytes()[self.pos..];
        let Some(end_rel) = rest.windows(2).position(|w| w == b"?>") else {
            return Err(WinRmError::Xml("unterminated XML declaration"));
        };
        let decl = self
            .text
            .get(self.pos..self.pos + end_rel)
            .ok_or(WinRmError::Xml("invalid UTF-8 in XML declaration"))?;
        if decl.contains('<') || decl.contains('>') {
            return Err(WinRmError::Xml("malformed XML declaration"));
        }
        self.validate_xml_decl_attrs(decl)?;
        self.pos += end_rel + 2;
        Ok(())
    }

    fn validate_xml_decl_attrs(&self, decl: &str) -> Result<(), WinRmError> {
        let mut sub = XmlParser {
            text: decl,
            pos: 0,
            limits: XmlParseLimits {
                max_bytes: decl.len(),
                max_depth: 1,
                max_elements: 1,
                max_attrs: 3,
                max_name_bytes: 16,
                max_text_bytes: 32,
                max_ns_uri_bytes: 0,
                max_total_ns_bytes: 0,
                max_retained_bytes: 128,
            },
            element_count: 0,
            declared_ns_bytes: 0,
            retained_bytes: 0,
            ns_intern: BTreeMap::new(),
            active_ns: BTreeMap::new(),
        };
        let mut seen_version = false;
        let mut seen_encoding = false;
        let mut seen_standalone = false;
        loop {
            let before_ws = sub.pos;
            sub.skip_ws();
            if sub.pos == sub.bytes().len() {
                break;
            }
            if sub.pos == before_ws {
                return Err(WinRmError::Xml(
                    "expected whitespace before XML declaration attribute",
                ));
            }
            let name = sub.parse_name_slice()?;
            sub.skip_ws();
            if sub.peek() != Some(b'=') {
                return Err(WinRmError::Xml("expected `=` in XML declaration"));
            }
            sub.pos += 1;
            sub.skip_ws();
            let val = sub.parse_decl_literal_value()?;
            match name {
                "version" => {
                    if seen_version {
                        return Err(WinRmError::Xml("duplicate attribute in XML declaration"));
                    }
                    if val != "1.0" {
                        return Err(WinRmError::Xml("only XML version 1.0 is supported"));
                    }
                    seen_version = true;
                }
                "encoding" => {
                    if seen_encoding {
                        return Err(WinRmError::Xml("duplicate attribute in XML declaration"));
                    }
                    if !seen_version || seen_standalone {
                        return Err(WinRmError::Xml("XML declaration attributes out of order"));
                    }
                    if !matches!(
                        val.as_bytes(),
                        [b'u' | b'U', b't' | b'T', b'f' | b'F', b'-', b'8']
                    ) {
                        return Err(WinRmError::Xml("only UTF-8 XML encoding is supported"));
                    }
                    seen_encoding = true;
                }
                "standalone" => {
                    if seen_standalone {
                        return Err(WinRmError::Xml("duplicate attribute in XML declaration"));
                    }
                    if !seen_version {
                        return Err(WinRmError::Xml("XML declaration attributes out of order"));
                    }
                    if val != "yes" && val != "no" {
                        return Err(WinRmError::Xml(
                            "invalid standalone attribute in XML declaration",
                        ));
                    }
                    seen_standalone = true;
                }
                _ => {
                    return Err(WinRmError::Xml("unsupported attribute in XML declaration"));
                }
            }
        }
        if !seen_version {
            return Err(WinRmError::Xml("XML declaration missing version attribute"));
        }
        Ok(())
    }

    fn parse_ncname_component(
        &mut self,
        start: usize,
        start_err: &'static str,
    ) -> Result<(), WinRmError> {
        let rest = self
            .text
            .get(self.pos..)
            .ok_or(WinRmError::Xml("invalid UTF-8 boundary in XML name"))?;
        let mut chars = rest.chars();
        let Some(first) = chars.next() else {
            return Err(WinRmError::Xml(start_err));
        };
        if !is_xml_ncname_start(first) {
            return Err(WinRmError::Xml(start_err));
        }
        let mut advance = first.len_utf8();
        if (self.pos - start).saturating_add(advance) > self.limits.max_name_bytes {
            return Err(WinRmError::Xml("XML name exceeds maximum byte length"));
        }
        for ch in chars {
            if !is_xml_ncname_char(ch) {
                break;
            }
            advance = advance.saturating_add(ch.len_utf8());
            if (self.pos - start).saturating_add(advance) > self.limits.max_name_bytes {
                return Err(WinRmError::Xml("XML name exceeds maximum byte length"));
            }
        }
        self.pos += advance;
        Ok(())
    }

    fn parse_name_slice(&mut self) -> Result<&'a str, WinRmError> {
        let start = self.pos;
        if self.pos >= self.bytes().len() {
            return Err(WinRmError::Xml("unexpected EOF while parsing XML name"));
        }
        self.parse_ncname_component(start, "invalid XML name start character")?;
        if self.peek() == Some(b':') {
            self.pos += 1;
            if self.pos >= self.bytes().len() {
                return Err(WinRmError::Xml("XML name has empty local part after colon"));
            }
            self.parse_ncname_component(start, "invalid XML local name start character")?;
            if self.peek() == Some(b':') {
                return Err(WinRmError::Xml("XML name contains multiple colons"));
            }
        }
        self.text
            .get(start..self.pos)
            .ok_or(WinRmError::Xml("XML name is not valid UTF-8"))
    }

    fn parse_name(&mut self) -> Result<String, WinRmError> {
        self.parse_name_slice().map(str::to_owned)
    }

    fn parse_decl_literal_value(&mut self) -> Result<&'a str, WinRmError> {
        let Some(quote) = self.peek() else {
            return Err(WinRmError::Xml(
                "missing XML declaration attribute opening quote",
            ));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(WinRmError::Xml(
                "XML declaration attribute value must be quoted",
            ));
        }
        self.pos += 1;
        let rest = &self.bytes()[self.pos..];
        let Some(end_rel) = rest.iter().position(|&b| b == quote) else {
            return Err(WinRmError::Xml(
                "unterminated XML declaration attribute value",
            ));
        };
        if end_rel > self.limits.max_text_bytes {
            return Err(WinRmError::Xml(
                "XML declaration attribute exceeds maximum byte length",
            ));
        }
        let raw_val = &rest[..end_rel];
        if raw_val.iter().any(|&b| !b.is_ascii() || b == b'&') {
            return Err(WinRmError::Xml(
                "invalid character in XML declaration attribute value",
            ));
        }
        let slice = self
            .text
            .get(self.pos..self.pos + end_rel)
            .ok_or(WinRmError::Xml("invalid UTF-8 in XML declaration value"))?;
        self.pos += end_rel + 1;
        Ok(slice)
    }

    fn parse_attr_value(&mut self) -> Result<String, WinRmError> {
        let Some(quote) = self.peek() else {
            return Err(WinRmError::Xml("missing attribute opening quote"));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(WinRmError::Xml("attribute value must be quoted"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == quote {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'<' {
                return Err(WinRmError::Xml("unescaped `<` in XML attribute value"));
            }
            if b == b'&' {
                let ch = self.parse_entity_ref()?;
                self.push_bounded_char(&mut out, ch)?;
            } else {
                let ch = self.next_normalized_char()?;
                let normalized = if matches!(ch, '\t' | '\n') { ' ' } else { ch };
                self.push_bounded_char(&mut out, normalized)?;
            }
        }
        Err(WinRmError::Xml("unterminated XML attribute value"))
    }

    fn next_char(&mut self) -> Result<char, WinRmError> {
        let rest = self
            .text
            .get(self.pos..)
            .ok_or(WinRmError::Xml("invalid UTF-8 boundary in XML input"))?;
        let ch = rest
            .chars()
            .next()
            .ok_or(WinRmError::Xml("unexpected EOF in XML stream"))?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }

    /// Read the next character applying XML 1.0 §2.11 end-of-line normalization:
    /// both literal `\r\n` and lone literal `\r` normalize to a single `\n`.
    /// Numeric character references (`&#13;` / `&#xD;`) bypass this method and remain `\r`.
    fn next_normalized_char(&mut self) -> Result<char, WinRmError> {
        let ch = self.next_char()?;
        if ch == '\r' {
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
            return Ok('\n');
        }
        Ok(ch)
    }

    fn push_bounded_char(&mut self, out: &mut String, ch: char) -> Result<(), WinRmError> {
        let ch_len = ch.len_utf8();
        if out.len().saturating_add(ch_len) > self.limits.max_text_bytes {
            return Err(WinRmError::Xml(
                "XML text or attribute exceeds maximum byte length",
            ));
        }
        self.charge_retained_bytes(ch_len)?;
        out.push(ch);
        Ok(())
    }

    fn parse_entity_ref(&mut self) -> Result<char, WinRmError> {
        // Consume '&'
        self.pos += 1;
        let rest = &self.bytes()[self.pos..];
        let Some(end_rel) = rest.iter().position(|&b| b == b';') else {
            return Err(WinRmError::Xml("unterminated XML entity reference"));
        };
        if end_rel > 12 {
            return Err(WinRmError::Xml(
                "XML entity reference exceeds maximum length",
            ));
        }
        let entity = self
            .text
            .get(self.pos..self.pos + end_rel)
            .ok_or(WinRmError::Xml("invalid UTF-8 in XML entity reference"))?;
        self.pos += end_rel + 1;
        decode_entity(entity)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, WinRmError> {
        if depth > self.limits.max_depth {
            return Err(WinRmError::Xml("XML nesting depth exceeds maximum limit"));
        }
        self.element_count += 1;
        if self.element_count > self.limits.max_elements {
            return Err(WinRmError::Xml("XML element count exceeds maximum limit"));
        }
        if self.peek() != Some(b'<') {
            return Err(WinRmError::Xml("expected `<` at start of XML element"));
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let local_name = split_local_name(&name).to_owned();
        self.charge_retained_bytes(name.len().saturating_add(local_name.len()))?;

        let mut attributes = BTreeMap::new();
        let self_closing = loop {
            let before_ws = self.pos;
            self.skip_ws();
            if self.starts_with(b"/>") {
                self.pos += 2;
                break true;
            }
            if self.peek() == Some(b'>') {
                self.pos += 1;
                break false;
            }
            if self.pos == before_ws {
                return Err(WinRmError::Xml("expected whitespace before XML attribute"));
            }
            if attributes.len() >= self.limits.max_attrs {
                return Err(WinRmError::Xml(
                    "XML element exceeds maximum attribute count",
                ));
            }
            let attr_name = self.parse_name()?;
            self.charge_retained_bytes(attr_name.len())?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(WinRmError::Xml("expected `=` after XML attribute name"));
            }
            self.pos += 1;
            self.skip_ws();
            let attr_val = self.parse_attr_value()?;
            if attributes.insert(attr_name, attr_val).is_some() {
                return Err(WinRmError::Xml("duplicate attribute on XML element"));
            }
        };

        let (namespace_uri, undo) = self.push_namespace_scope(&name, &attributes)?;

        if self_closing {
            self.pop_namespace_scope(undo);
            return Ok(XmlElement {
                name,
                local_name,
                namespace_uri,
                attributes,
                children: Vec::new(),
                text: String::new(),
                has_comments_or_refs: false,
            });
        }

        let body_res = self.parse_element_body(depth, &name);
        self.pop_namespace_scope(undo);
        let (children, text, has_comments_or_refs) = body_res?;
        Ok(XmlElement {
            name,
            local_name,
            namespace_uri,
            attributes,
            children,
            text,
            has_comments_or_refs,
        })
    }

    fn parse_element_body(
        &mut self,
        depth: usize,
        name: &str,
    ) -> Result<(Vec<XmlElement>, String, bool), WinRmError> {
        let mut children = Vec::new();
        let mut text = String::new();
        let mut has_comments_or_refs = false;
        loop {
            let Some(b) = self.peek() else {
                return Err(WinRmError::Xml("unclosed XML element"));
            };
            if b == b'<' {
                if self.starts_with(b"</") {
                    self.pos += 2;
                    let close_name = self.parse_name()?;
                    self.skip_ws();
                    if self.peek() != Some(b'>') {
                        return Err(WinRmError::Xml("expected `>` in XML closing tag"));
                    }
                    self.pos += 1;
                    if close_name != name {
                        return Err(WinRmError::Xml("mismatched XML closing tag"));
                    }
                    return Ok((children, text, has_comments_or_refs));
                }
                if self.starts_with(b"<!--") {
                    self.pos += 4;
                    self.skip_comment_body()?;
                    has_comments_or_refs = true;
                    continue;
                }
                if self.starts_with(b"<!") {
                    return Err(WinRmError::Xml(
                        "xml declarations, DOCTYPE, ENTITY, and CDATA are forbidden",
                    ));
                }
                if self.starts_with(b"<?") {
                    return Err(WinRmError::Xml("unexpected XML processing instruction"));
                }
                let child = self.parse_element(depth + 1)?;
                children.push(child);
            } else if b == b'&' {
                let ch = self.parse_entity_ref()?;
                has_comments_or_refs = true;
                self.push_bounded_char(&mut text, ch)?;
            } else {
                if self.starts_with(b"]]>") {
                    return Err(WinRmError::Xml("disallowed `]]>` sequence in XML text"));
                }
                let ch = self.next_normalized_char()?;
                self.push_bounded_char(&mut text, ch)?;
            }
        }
    }
}

fn decode_entity(entity: &str) -> Result<char, WinRmError> {
    match entity {
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "amp" => Ok('&'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        _ => {
            let rest = entity
                .strip_prefix('#')
                .ok_or(WinRmError::Xml("unknown or external XML entity reference"))?;
            let code_point = if let Some(hex) = rest.strip_prefix('x') {
                if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(WinRmError::Xml(
                        "invalid hexadecimal XML character reference",
                    ));
                }
                u32::from_str_radix(hex, 16)
                    .map_err(|_| WinRmError::Xml("invalid hexadecimal XML character reference"))?
            } else {
                if rest.is_empty() || rest.len() > 7 || !rest.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(WinRmError::Xml("invalid decimal XML character reference"));
                }
                rest.parse::<u32>()
                    .map_err(|_| WinRmError::Xml("invalid decimal XML character reference"))?
            };
            let ch = char::from_u32(code_point).ok_or(WinRmError::Xml(
                "numeric XML character reference is not a valid scalar",
            ))?;
            if !is_valid_xml_char(ch) {
                return Err(WinRmError::Xml(
                    "numeric XML character reference is not a legal XML 1.0 character",
                ));
            }
            Ok(ch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_soap_envelope_with_bom_decl_comments_and_entities()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <!-- outer comment -->
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
              <s:Body>
                <Item a="1&amp;2&quot;&apos;&lt;&gt;" b='ok'>hello &lt;world&gt; &#65; &#x42;<!-- inner --></Item>
                <Empty/>
              </s:Body>
            </s:Envelope>
            <!-- trailing -->"#,
        );
        let doc = parse_document(&raw)?;
        assert_eq!(doc.root.name, "s:Envelope");
        assert_eq!(doc.root.local_name, "Envelope");
        assert_eq!(
            doc.root.namespace_uri.as_deref(),
            Some("http://www.w3.org/2003/05/soap-envelope")
        );
        assert!(
            doc.root
                .has_ns("http://www.w3.org/2003/05/soap-envelope", "Envelope")
        );
        assert!(!doc.root.has_ns("http://spoofed.example/soap", "Envelope"));
        assert_eq!(doc.root.attr("s"), None);
        assert_eq!(
            doc.root.attr("xmlns:s"),
            Some("http://www.w3.org/2003/05/soap-envelope")
        );
        let body = doc
            .root
            .child_by_ns("http://www.w3.org/2003/05/soap-envelope", "Body")
            .ok_or("missing namespaced Body")?;
        assert_eq!(
            doc.root
                .children_by_ns("http://www.w3.org/2003/05/soap-envelope", "Body")
                .len(),
            1
        );
        assert!(
            doc.root
                .child_by_ns("http://spoofed.example/soap", "Body")
                .is_none()
        );
        assert_eq!(body.children_by_local("Item").len(), 1);
        let item = body.child_by_local("Item").ok_or("missing Item")?;
        assert_eq!(item.namespace_uri, None);
        assert_eq!(item.attr("a"), Some("1&2\"'<>"));
        assert_eq!(item.attr("b"), Some("ok"));
        assert_eq!(item.text, "hello <world> A B");
        assert!(body.child_by_local("Empty").is_some());
        assert!(body.child_by_local("Missing").is_none());
        Ok(())
    }

    #[test]
    fn xml_namespace_resolution_and_rejection_invariants() -> Result<(), Box<dyn std::error::Error>>
    {
        // Valid alternate prefixes, default namespace inheritance, undeclaration, and xml:lang.
        let xml = br#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns="urn:default:outer">
            <env:Header xml:lang="en-US">
                <addr:RelatesTo xmlns:addr="http://schemas.xmlsoap.org/ws/2004/08/addressing">uuid:1</addr:RelatesTo>
                <Inherited/>
                <Reset xmlns=""><Bare/></Reset>
            </env:Header>
        </env:Envelope>"#;
        let doc = parse_document(xml)?;
        assert!(
            doc.root
                .has_ns("http://www.w3.org/2003/05/soap-envelope", "Envelope")
        );
        let hdr = doc
            .root
            .child_by_ns("http://www.w3.org/2003/05/soap-envelope", "Header")
            .ok_or("missing env:Header")?;
        let rel = hdr
            .child_by_ns(
                "http://schemas.xmlsoap.org/ws/2004/08/addressing",
                "RelatesTo",
            )
            .ok_or("missing addr:RelatesTo")?;
        assert_eq!(rel.text, "uuid:1");
        let inh = hdr
            .child_by_ns("urn:default:outer", "Inherited")
            .ok_or("missing Inherited")?;
        assert_eq!(inh.namespace_uri.as_deref(), Some("urn:default:outer"));
        let reset = hdr.child_by_local("Reset").ok_or("missing Reset")?;
        assert_eq!(reset.namespace_uri, None);
        let bare = reset.child_by_local("Bare").ok_or("missing Bare")?;
        assert_eq!(bare.namespace_uri, None);

        // Explicit xml prefix bound to reserved URI is valid.
        let xml_bound = parse_document(
            br#"<r xmlns:xml="http://www.w3.org/XML/1998/namespace"><xml:item/></r>"#,
        )?;
        assert!(
            xml_bound
                .root
                .child_by_ns(XML_RESERVED_NS, "item")
                .is_some()
        );

        // Unbound element/attribute prefixes, prefixed undeclaration, reserved bindings, and
        // duplicate expanded attributes MUST all fail closed.
        let bad_ns_cases: &[&[u8]] = &[
            b"<s:Envelope/>",
            b"<r p:attr=\"1\"/>",
            b"<r xmlns:p=\"\"/>",
            b"<r xmlns:xmlns=\"urn:bad\"/>",
            b"<xmlns:r/>",
            b"<r xmlns=\"http://www.w3.org/XML/1998/namespace\"/>",
            b"<r xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
            b"<r xmlns:xml=\"urn:wrong\"/>",
            b"<r xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
            b"<r xmlns:p=\"http://www.w3.org/2000/xmlns/\"/>",
            b"<r xmlns:a=\"urn:same\" xmlns:b=\"urn:same\" a:x=\"1\" b:x=\"2\"/>",
        ];
        for case in bad_ns_cases {
            assert!(
                parse_document(case).is_err(),
                "expected namespace error for {:?}",
                String::from_utf8_lossy(case)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_doctype_entity_cdata_and_processing_instructions() {
        let cases: &[&[u8]] = &[
            b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
            b"<?xml version=\"1.0\"?><!DOCTYPE a><a/>",
            b"<r><![CDATA[hello]]></r>",
            b"<r><?pi data?></r>",
            b"<?pi data?><r/>",
            b"<?xmlfoo version=\"1.0\"?><r/>",
            b"<r>&xxe;</r>",
            b"<r>&unknown;</r>",
            b"<r>&#0;</r>",
            b"<r>&#x0;</r>",
            b"<r>&#xD800;</r>",
            b"<r>&#x110000;</r>",
            b"<r>&#x;</r>",
            b"<r>&#;</r>",
            b"<r>&#x1234567;</r>",
            b"<r>&#12345678;</r>",
            b"<r>&#xZZ;</r>",
            b"<r>&#12a;</r>",
            b"<r>&amp</r>",
            b"<r>&toolongentityname;</r>",
            b"<r>a]]>b</r>",
        ];
        for case in cases {
            assert!(
                parse_document(case).is_err(),
                "expected error for {:?}",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn rejects_malformed_structure_and_duplicate_attrs() {
        let cases: &[&[u8]] = &[
            b"",
            b"   ",
            b"not xml",
            b"<a",
            b"<a>",
            b"<a></b>",
            b"<a></a",
            b"<a x=\"1\" x=\"2\"/>",
            b"<a x=\"1\"y=\"2\"/>",
            b"<a x/>",
            b"<a x=1/>",
            b"<a x=\"<bad\"/>",
            b"<a x=\"unterminated/>",
            b"<a:b:c/>",
            b"<a:/>",
            b"<1bad/>",
            b"<a/>trailing",
            b"<!-- bad -- comment --><a/>",
            b"<!-- trailing ---><a/>",
            b"<!-- unterminated",
            b"<?xml version=\"1.1\"?><a/>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>",
            b"<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
            b"<?xml version=\"1.0\" foo=\"bar\"?><a/>",
            b"<?xml encoding=\"UTF-8\"?><a/>",
            b"<?xml version=\"1.0\" version=\"1.0\"?><a/>",
            b"<?xml version=\"1.0\" <bad?> <a/>",
            b"<?xml version=\"1.0\" > <a/>",
            b"<?xml version=\"1.0\" ",
            b"<?xml version=\"1.0\" encoding?><a/>",
            b"\xFF<a/>",
            b"<a>\x00</a>",
            b"<a>\x0B</a>",
        ];
        for case in cases {
            assert!(
                parse_document(case).is_err(),
                "expected error for {:?}",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn enforces_all_tight_resource_limits() {
        assert!(parse_document_with_limits(b"<a/>", 3, 4, 4, 4, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<a><b><c/></b></a>", 64, 2, 10, 4, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<a><b/><c/></a>", 64, 4, 2, 4, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<a x=\"1\" y=\"2\"/>", 64, 4, 4, 1, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<abcdefghi/>", 64, 4, 4, 4, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<a>123456789</a>", 64, 4, 4, 4, 8, 8).is_err());
        assert!(parse_document_with_limits(b"<a x=\"123456789\"/>", 64, 4, 4, 4, 8, 8).is_err());
        // Exactly at boundary succeeds
        assert!(parse_document_with_limits(b"<a><b>12345678</b></a>", 22, 2, 2, 0, 1, 8).is_ok());
    }

    #[test]
    fn xml_escapers_roundtrip_and_reject_illegal_chars() -> Result<(), Box<dyn std::error::Error>> {
        let escaped_text = escape_xml_text("a & b < c > d \r\n\t")?;
        assert_eq!(escaped_text, "a &amp; b &lt; c &gt; d &#xD;\n\t");
        let escaped_attr = escape_xml_attr("a & \"b\" 'c' < > \r\n\t")?;
        assert_eq!(
            escaped_attr,
            "a &amp; &quot;b&quot; &apos;c&apos; &lt; &gt; &#xD;&#xA;&#x9;"
        );
        assert!(escape_xml_text("bad\0nul").is_err());
        assert!(escape_xml_attr("bad\x07bell").is_err());

        // Roundtrip through parse_document
        let xml = format!("<r v=\"{escaped_attr}\">{escaped_text}</r>");
        let doc = parse_document(xml.as_bytes())?;
        assert_eq!(doc.root.text, "a & b < c > d \r\n\t");
        assert_eq!(doc.root.attr("v"), Some("a & \"b\" 'c' < > \r\n\t"));

        // XML 1.0 §2.11 EOL normalization: literal CRLF and lone CR normalize to single LF in
        // text and single space in attributes, while numeric character references (`&#13;` /
        // `&#xD;`) preserve literal CR.
        let eol_doc = parse_document(
            b"<r xmlns:p=\"urn:p\" p:v=\"prefixed\" a=\"x\r\ny\rz\tw&#xD;&#10;\" b=\"&#13;\">l1\r\nl2\rl3&#xD;l4&#13;\n</r>",
        )?;
        assert_eq!(eol_doc.root.attr("v"), None);
        assert_eq!(eol_doc.root.attr("p:v"), Some("prefixed"));
        assert_eq!(eol_doc.root.attr("a"), Some("x y z w\r\n"));
        assert_eq!(eol_doc.root.attr("b"), Some("\r"));
        assert_eq!(eol_doc.root.text, "l1\nl2\nl3\rl4\r\n");
        Ok(())
    }

    #[test]
    fn attribute_whitespace_normalization_and_unicode_text()
    -> Result<(), Box<dyn std::error::Error>> {
        let xml = b"<r a=\"x\ty\nz\rw\">caf\xC3\xA9</r>";
        let doc = parse_document(xml)?;
        assert_eq!(doc.root.attr("a"), Some("x y z w"));
        assert_eq!(doc.root.text, "caf\u{00E9}");
        Ok(())
    }

    #[test]
    fn exact_xml_boundaries_self_closing_decl_and_numeric_entities()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MAX_XML_TEXT_BYTES, 262_144);

        // Self-closing elements (root and child) advance parser position properly.
        let root_sc = parse_document(b"<r/>")?;
        assert_eq!(root_sc.root.local_name, "r");
        let child_sc = parse_document(b"<r><a k=\"1\"/><b/></r>")?;
        assert_eq!(child_sc.root.children.len(), 2);

        // Single-quoted XML declaration and invalid decl characters (`<`, `>`, `&`, non-ASCII).
        assert!(parse_document(b"<?xml version='1.0' encoding='UTF-8'?><r/>").is_ok());
        assert_eq!(
            parse_document(b"<?xml version=\"1.0\" < ?><r/>"),
            Err(WinRmError::Xml("malformed XML declaration"))
        );
        assert_eq!(
            parse_document(b"<?xml version=\"1.0\" > ?><r/>"),
            Err(WinRmError::Xml("malformed XML declaration"))
        );
        assert_eq!(
            parse_document(b"<?xml version=\"1.0\" encoding=\"UTF&8\"?><r/>"),
            Err(WinRmError::Xml(
                "invalid character in XML declaration attribute value"
            ))
        );
        assert_eq!(
            parse_document(b"<?xml version=\"1.0\" encoding=\"UTF\xC3\xA98\"?><r/>"),
            Err(WinRmError::Xml(
                "invalid character in XML declaration attribute value"
            ))
        );
        // Exact 32-byte decl value reaches encoding check; 33-byte hits length ceiling.
        let decl_32 = format!(
            "<?xml version=\"1.0\" encoding=\"{}\"?><r/>",
            "A".repeat(32)
        );
        let decl_33 = format!(
            "<?xml version=\"1.0\" encoding=\"{}\"?><r/>",
            "A".repeat(33)
        );
        assert_eq!(
            parse_document(decl_32.as_bytes()),
            Err(WinRmError::Xml("only UTF-8 XML encoding is supported"))
        );
        assert_eq!(
            parse_document(decl_33.as_bytes()),
            Err(WinRmError::Xml(
                "XML declaration attribute exceeds maximum byte length"
            ))
        );

        // Exact max_name_bytes boundary (8 ok, 9 err).
        assert!(parse_document_with_limits(b"<abcdefgh/>", 64, 4, 4, 4, 8, 8).is_ok());
        assert_eq!(
            parse_document_with_limits(b"<abcdefghi/>", 64, 4, 4, 4, 8, 8),
            Err(WinRmError::Xml("XML name exceeds maximum byte length"))
        );

        // Exact 12-byte entity reference reaches decode_entity; 13-byte hits length ceiling.
        assert_eq!(
            parse_document(b"<r>&aaaaaaaaaaaa;</r>"),
            Err(WinRmError::Xml("unknown or external XML entity reference"))
        );
        assert_eq!(
            parse_document(b"<r>&aaaaaaaaaaaaa;</r>"),
            Err(WinRmError::Xml(
                "XML entity reference exceeds maximum length"
            ))
        );

        // Exact 6-hex-digit and 7-decimal-digit numeric character references + invalid forms.
        assert_eq!(decode_entity("#x000041"), Ok('A'));
        assert_eq!(decode_entity("#x10FFFF"), Ok('\u{10FFFF}'));
        assert!(decode_entity("#x").is_err());
        assert!(decode_entity("#x0000041").is_err());
        assert!(decode_entity("#x4G").is_err());

        assert_eq!(decode_entity("#0000065"), Ok('A'));
        assert_eq!(decode_entity("#1114111"), Ok('\u{10FFFF}'));
        assert!(decode_entity("#").is_err());
        assert!(decode_entity("#00000065").is_err());
        assert!(decode_entity("#65a").is_err());

        // Element lookup helpers match only requested local names and namespaces.
        let tree = parse_document(
            b"<root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"><a:item>1</a:item><b:other>2</b:other><a:item>3</a:item><b:item>4</b:item></root>",
        )?;
        let by_local: Vec<&str> = tree
            .root
            .children_by_local("item")
            .into_iter()
            .map(|e| e.text.as_str())
            .collect();
        assert_eq!(by_local, vec!["1", "3", "4"]);
        assert!(tree.root.children_by_local("missing").is_empty());
        assert_eq!(
            tree.root.child_by_local("other").map(|e| e.text.as_str()),
            Some("2")
        );
        assert!(tree.root.child_by_local("missing").is_none());
        let by_ns: Vec<&str> = tree
            .root
            .children_by_ns("urn:a", "item")
            .into_iter()
            .map(|e| e.text.as_str())
            .collect();
        assert_eq!(by_ns, vec!["1", "3"]);
        assert_eq!(
            tree.root
                .child_by_ns("urn:b", "item")
                .map(|e| e.text.as_str()),
            Some("4")
        );
        Ok(())
    }

    #[test]
    fn xml_namespace_interning_bounds_memory_and_restores_scopes()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. 4,000 elements inheriting a 2 KiB namespace URI share a single `Arc<str>` allocation
        // and stay well under `MAX_XML_RETAINED_BYTES`.
        let long_ns = format!("urn:{}", "a".repeat(MAX_XML_NAMESPACE_URI_BYTES - 4));
        assert_eq!(long_ns.len(), MAX_XML_NAMESPACE_URI_BYTES);
        let mut big = format!("<r xmlns=\"{long_ns}\">");
        for _ in 0..3_999 {
            big.push_str("<i/>");
        }
        big.push_str("</r>");
        let doc = parse_document(big.as_bytes())?;
        assert_eq!(doc.root.children.len(), 3_999);
        assert!(doc.retained_storage_bytes() <= MAX_XML_RETAINED_BYTES);
        let root_arc = doc
            .root
            .namespace_uri
            .as_ref()
            .ok_or("missing root namespace")?;
        assert_eq!(root_arc.as_ref(), long_ns.as_str());
        for child in &doc.root.children {
            let child_arc = child
                .namespace_uri
                .as_ref()
                .ok_or("missing inherited namespace")?;
            assert!(
                Arc::ptr_eq(root_arc, child_arc),
                "inherited namespace must share interned Arc<str>"
            );
        }

        // 2. Per-URI ceiling (`MAX_XML_NAMESPACE_URI_BYTES`) and total distinct URI ceiling
        // (`MAX_XML_TOTAL_NAMESPACE_BYTES`) fail closed.
        let too_long_ns = format!("urn:{}", "b".repeat(MAX_XML_NAMESPACE_URI_BYTES - 3));
        assert_eq!(too_long_ns.len(), MAX_XML_NAMESPACE_URI_BYTES + 1);
        let too_long_xml = format!("<r xmlns=\"{too_long_ns}\"/>");
        assert_eq!(
            parse_document(too_long_xml.as_bytes()),
            Err(WinRmError::Xml(
                "XML namespace URI exceeds maximum byte length"
            ))
        );

        assert_eq!(MAX_XML_NAMESPACE_URI_BYTES, 2_048);
        assert_eq!(MAX_XML_TOTAL_NAMESPACE_BYTES, 16_384);
        assert_eq!(MAX_XML_RETAINED_BYTES, 1_048_576);
        let default_limits = XmlParseLimits {
            max_bytes: MAX_XML_BYTES,
            max_depth: MAX_XML_DEPTH,
            max_elements: MAX_XML_ELEMENTS,
            max_attrs: MAX_XML_ATTRS_PER_ELEMENT,
            max_name_bytes: MAX_XML_NAME_BYTES,
            max_text_bytes: MAX_XML_TEXT_BYTES,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        };
        let exact_total_limits = XmlParseLimits {
            max_total_ns_bytes: 22,
            ..default_limits
        };
        assert!(
            parse_document_with_budget(
                br#"<r xmlns:a="urn:1234567" xmlns:b="urn:7654321"/>"#,
                exact_total_limits,
                true
            )
            .is_ok()
        );
        let tight_total_limits = XmlParseLimits {
            max_total_ns_bytes: 21,
            ..default_limits
        };
        assert_eq!(
            parse_document_with_budget(
                br#"<r xmlns:a="urn:1234567" xmlns:b="urn:7654321"/>"#,
                tight_total_limits,
                true
            ),
            Err(WinRmError::Xml(
                "XML total declared namespace bytes exceed maximum limit"
            ))
        );

        // 3. Retained document storage budget (`max_retained_bytes`) fails closed on expansion.
        let mut many_empty = String::from("<r>");
        for _ in 0..8 {
            many_empty.push_str("<item a=\"12345\"/>");
        }
        many_empty.push_str("</r>");
        let exact_retained_limits = XmlParseLimits {
            max_retained_bytes: 114,
            ..default_limits
        };
        let exact_doc =
            parse_document_with_budget(many_empty.as_bytes(), exact_retained_limits, true)?;
        assert_eq!(exact_doc.retained_storage_bytes(), 114);
        let tight_retained_limits = XmlParseLimits {
            max_retained_bytes: 113,
            ..default_limits
        };
        assert_eq!(
            parse_document_with_budget(many_empty.as_bytes(), tight_retained_limits, true),
            Err(WinRmError::Xml(
                "XML retained storage exceeds maximum byte budget"
            ))
        );

        // 4. Scoped namespace shadowing and default-namespace undeclaration restore outer bindings
        // accurately across sibling subtrees (verifying undo-stack restoration).
        let scoped = br#"<r xmlns="urn:outer" xmlns:p="urn:p1">
            <a xmlns="urn:inner" xmlns:p="urn:p2">
                <p:in1/>
                <b xmlns=""><bare/><p:in2/></b>
                <after_b/>
            </a>
            <after_a/>
            <p:after_p/>
        </r>"#;
        let scoped_doc = parse_document(scoped)?;
        let a = scoped_doc
            .root
            .child_by_ns("urn:inner", "a")
            .ok_or("missing a")?;
        assert!(a.child_by_ns("urn:p2", "in1").is_some());
        let b = a.child_by_local("b").ok_or("missing b")?;
        assert_eq!(b.namespace_uri, None);
        assert_eq!(
            b.child_by_local("bare")
                .and_then(|e| e.namespace_uri.as_deref()),
            None
        );
        assert!(b.child_by_ns("urn:p2", "in2").is_some());
        assert!(a.child_by_ns("urn:inner", "after_b").is_some());
        assert!(
            scoped_doc
                .root
                .child_by_ns("urn:outer", "after_a")
                .is_some()
        );
        assert!(scoped_doc.root.child_by_ns("urn:p1", "after_p").is_some());

        // 5. Deterministic pseudo-random tree with repeated namespace shadowing / undeclaration.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state
        };
        let uris = ["urn:ns:0", "urn:ns:1", "urn:ns:2", "urn:ns:3"];
        let mut rand_xml = String::from("<root xmlns=\"urn:root\" xmlns:k=\"urn:kroot\">");
        for idx in 0..40 {
            let pick = usize::try_from(next() % 4).unwrap_or(0);
            let uri = uris[pick];
            let undeclare = (next() & 1) == 1;
            if undeclare {
                rand_xml.push_str(&format!(
                    "<n{idx} xmlns=\"\" xmlns:k=\"{uri}\"><leaf/><k:tagged/></n{idx}>"
                ));
            } else {
                rand_xml.push_str(&format!(
                    "<n{idx} xmlns=\"{uri}\"><leaf/><k:tagged/></n{idx}>"
                ));
            }
            rand_xml.push_str(&format!("<after{idx}/><k:afterk{idx}/>"));
        }
        rand_xml.push_str("</root>");
        let rand_doc = parse_document(rand_xml.as_bytes())?;
        assert!(rand_doc.retained_storage_bytes() <= MAX_XML_RETAINED_BYTES);
        for idx in 0..40 {
            let after_name = format!("after{idx}");
            let afterk_name = format!("afterk{idx}");
            assert!(
                rand_doc.root.child_by_ns("urn:root", &after_name).is_some(),
                "default namespace must be restored after sibling {idx}"
            );
            assert!(
                rand_doc
                    .root
                    .child_by_ns("urn:kroot", &afterk_name)
                    .is_some(),
                "prefixed namespace must be restored after sibling {idx}"
            );
        }
        Ok(())
    }

    #[test]
    fn unicode_ncnames_and_simple_text_mixed_content_enforcement()
    -> Result<(), Box<dyn std::error::Error>> {
        // XML 1.0 5th Ed Unicode NameStartChar / NameChar across Latin-1, CJK, combining marks,
        // middle dot (U+00B7), and supplementary plane (U+10000).
        let xml = "<élément xmlns:ns_é=\"urn:fr\" café=\"1\" a\u{00B7}b=\"2\" c\u{0300}d=\"3\">\
            <ns_é:donnée>\u{20AC}</ns_é:donnée>\
            <日本語/>\
            <\u{10000}name/>\
        </élément>";
        let doc = parse_document(xml.as_bytes())?;
        assert_eq!(doc.root.local_name, "élément");
        assert_eq!(doc.root.attr("café"), Some("1"));
        assert_eq!(doc.root.attr("a\u{00B7}b"), Some("2"));
        assert_eq!(doc.root.attr("c\u{0300}d"), Some("3"));
        let child = doc
            .root
            .child_by_ns("urn:fr", "donnée")
            .ok_or("missing Unicode prefixed child")?;
        assert_eq!(child.simple_text()?, "\u{20AC}");
        assert!(doc.root.child_by_local("日本語").is_some());
        assert!(doc.root.child_by_local("\u{10000}name").is_some());

        // Disallowed start characters (middle dot, combining diacritic, multiplication sign U+00D7,
        // division sign U+00F7, invalid colon forms).
        for bad in [
            "<\u{00B7}bad/>",
            "<\u{0300}bad/>",
            "<\u{00D7}bad/>",
            "<\u{00F7}bad/>",
            "<:bad/>",
            "<bad:/>",
            "<a:b:c/>",
            "<a:\u{00B7}b/>",
        ] {
            assert!(
                parse_document(bad.as_bytes()).is_err(),
                "expected invalid XML name rejection for {bad:?}"
            );
        }

        // max_name_bytes still bounds multi-byte UTF-8 names strictly.
        let tight = XmlParseLimits {
            max_bytes: MAX_XML_BYTES,
            max_depth: MAX_XML_DEPTH,
            max_elements: MAX_XML_ELEMENTS,
            max_attrs: MAX_XML_ATTRS_PER_ELEMENT,
            max_name_bytes: 4,
            max_text_bytes: MAX_XML_TEXT_BYTES,
            max_ns_uri_bytes: MAX_XML_NAMESPACE_URI_BYTES,
            max_total_ns_bytes: MAX_XML_TOTAL_NAMESPACE_BYTES,
            max_retained_bytes: MAX_XML_RETAINED_BYTES,
        };
        assert!(parse_document_with_budget("<éé/>".as_bytes(), tight, true).is_ok()); // 4 UTF-8 bytes
        assert!(parse_document_with_budget("<ééa/>".as_bytes(), tight, true).is_err()); // 5 UTF-8 bytes

        // simple_text() rejects mixed content elements cleanly.
        let mixed = parse_document(b"<r>before<c/>after</r>")?;
        assert_eq!(mixed.root.text, "beforeafter");
        assert!(mixed.root.simple_text().is_err());
        let simple = parse_document(b"<r>pure</r>")?;
        assert_eq!(simple.root.simple_text()?, "pure");

        // XML 1.0 §2.8 declaration grammar: no leading whitespace before `<?xml`, mandatory
        // whitespace between pseudo-attributes, and strict `version -> encoding -> standalone`
        // ordering.
        assert!(
            parse_document(b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?><r/>")
                .is_ok()
        );
        assert!(parse_document(b"<?xml version=\"1.0\" standalone=\"yes\"?><r/>").is_ok());
        for bad_decl in [
            &b" <?xml version=\"1.0\"?><r/>"[..],
            &b"\n<?xml version=\"1.0\"?><r/>"[..],
            &b"<!-- c --><?xml version=\"1.0\"?><r/>"[..],
            &b"<?xml version=\"1.0\"encoding=\"UTF-8\"?><r/>"[..],
            &b"<?xml version=\"1.0\"standalone=\"yes\"?><r/>"[..],
            &b"<?xml version=\"1.0\" encoding=\"UTF-8\"standalone=\"no\"?><r/>"[..],
            &b"<?xml encoding=\"UTF-8\" version=\"1.0\"?><r/>"[..],
            &b"<?xml standalone=\"yes\" version=\"1.0\"?><r/>"[..],
            &b"<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><r/>"[..],
            &b"<?xml version=\"1.0\" version=\"1.0\"?><r/>"[..],
        ] {
            assert!(
                parse_document(bad_decl).is_err(),
                "expected XML declaration grammar rejection for {:?}",
                std::str::from_utf8(bad_decl)
            );
        }

        // BTreeMap-backed active_ns and ns_intern preserve exact nested shadowing, default
        // namespace unbinding, and shared Arc interning across many namespace declarations.
        let mut decls = String::from("<root xmlns=\"urn:def:0\"");
        for i in 0..24 {
            decls.push_str(&format!(" xmlns:p{i}=\"urn:ns:{i}\""));
        }
        decls.push_str(
            "><p0:a xmlns:p0=\"urn:ns:shadow\" xmlns=\"\"><p0:inner/><unqualified/></p0:a><p0:after/><p23:last/><def_after/></root>",
        );
        let ns_doc = parse_document(decls.as_bytes())?;
        assert_eq!(ns_doc.root.namespace_uri.as_deref(), Some("urn:def:0"));
        assert_eq!(ns_doc.root.children.len(), 4);
        let first = &ns_doc.root.children[0];
        assert_eq!(first.namespace_uri.as_deref(), Some("urn:ns:shadow"));
        assert_eq!(
            first.children[0].namespace_uri.as_deref(),
            Some("urn:ns:shadow")
        );
        assert_eq!(first.children[1].namespace_uri.as_deref(), None);
        assert_eq!(
            ns_doc.root.children[1].namespace_uri.as_deref(),
            Some("urn:ns:0")
        );
        assert_eq!(
            ns_doc.root.children[2].namespace_uri.as_deref(),
            Some("urn:ns:23")
        );
        assert_eq!(
            ns_doc.root.children[3].namespace_uri.as_deref(),
            Some("urn:def:0")
        );
        assert!(
            ns_doc
                .root
                .namespace_uri
                .as_ref()
                .zip(ns_doc.root.children[3].namespace_uri.as_ref())
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
        );
        assert_eq!(
            validate_xml_input_bytes_with_bom_policy(b"\xEF\xBB\xBF<a/>", 1024, false),
            Err(WinRmError::Xml(
                "unexpected leading UTF-8 BOM in XML document"
            ))
        );
        assert_eq!(
            validate_xml_input_bytes_with_bom_policy(b"\xEF\xBB\xBF<a/>", 1024, true),
            Ok("<a/>")
        );
        assert_eq!(
            parse_document_without_bom(b"\xEF\xBB\xBF<a/>").err(),
            Some(WinRmError::Xml(
                "unexpected leading UTF-8 BOM in XML document"
            ))
        );
        // strict_simple_text accepts plain literal text and self-closing elements, but rejects
        // child elements, embedded XML comments, and entity/character references.
        assert_eq!(
            parse_document(b"<r>plain-text</r>")?
                .root
                .strict_simple_text()?,
            "plain-text"
        );
        assert_eq!(parse_document(b"<r/>")?.root.strict_simple_text()?, "");
        assert_eq!(
            parse_document(b"<r>a<c/>b</r>")?.root.strict_simple_text(),
            Err(WinRmError::Xml(
                "unexpected child element inside simple-content XML element"
            ))
        );
        for non_literal in [
            &b"<r>a<!--c-->b</r>"[..],
            &b"<r>&#x41;B</r>"[..],
            &b"<r>a&amp;b</r>"[..],
        ] {
            let elem = parse_document(non_literal)?.root;
            assert!(elem.simple_text().is_ok());
            assert_eq!(
                elem.strict_simple_text(),
                Err(WinRmError::Xml(
                    "unexpected XML comment or character/entity reference inside strict simple-content element"
                ))
            );
        }
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_xml_escape_text_and_attr_reject_illegal_and_roundtrip() {
        let cp: u32 = kani::any();
        let Some(ch) = char::from_u32(cp) else {
            return;
        };
        let text_res = escape_xml_text_char(ch);
        let attr_res = escape_xml_attr_char(ch);
        assert_eq!(text_res.is_ok(), is_valid_xml_char(ch));
        assert_eq!(attr_res.is_ok(), is_valid_xml_char(ch));
        kani::cover!(text_res.is_ok());
        kani::cover!(text_res.is_err());

        if let Ok(opt) = text_res {
            match opt {
                Some(rep) => {
                    assert!(matches!(rep, "&amp;" | "&lt;" | "&gt;" | "&#xD;"));
                    kani::cover!(true);
                }
                None => {
                    assert!(!matches!(ch, '&' | '<' | '>' | '\r'));
                    kani::cover!(true);
                }
            }
        }
        if let Ok(opt) = attr_res {
            match opt {
                Some(rep) => {
                    assert!(matches!(
                        rep,
                        "&amp;"
                            | "&lt;"
                            | "&gt;"
                            | "&quot;"
                            | "&apos;"
                            | "&#xD;"
                            | "&#xA;"
                            | "&#x9;"
                    ));
                    kani::cover!(true);
                }
                None => {
                    assert!(!matches!(
                        ch,
                        '&' | '<' | '>' | '"' | '\'' | '\r' | '\n' | '\t'
                    ));
                    kani::cover!(true);
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_xml_decode_entity_rejects_external_entities_and_illegal_scalars() {
        // 1. Arbitrary 3-byte ASCII entity names never decode unless strictly `"amp"`.
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        kani::assume(a < 0x80 && b < 0x80 && c < 0x80 && a != b'#');
        let bytes = [a, b, c];
        if let Ok(name) = std::str::from_utf8(&bytes) {
            let res = decode_entity(name);
            assert_eq!(res.as_ref().ok().copied(), (name == "amp").then_some('&'));
            kani::cover!(res.is_ok());
            kani::cover!(res.is_err());
        }

        // 2. Single-digit decimal character references (`&#0;`..`&#9;`) only accept TAB (`&#9;`).
        let d: u8 = kani::any();
        kani::assume(d < 0x80);
        let dec = [b'#', d];
        if let Ok(s) = std::str::from_utf8(&dec) {
            let res = decode_entity(s);
            assert_eq!(res.as_ref().ok().copied(), (d == b'9').then_some('\t'));
            kani::cover!(res.is_ok());
            kani::cover!(res.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_xml_parser_enforces_byte_limit_utf8_and_rejects_doctype() {
        // `parse_document_with_budget` unconditionally runs
        // `validate_xml_input_bytes_with_bom_policy` at entry and
        // `validate_xml_root_opening_token` before `parse_element`. Proving universal symbolic
        // rejection on both entry gates keeps CBMC symex linear while guaranteeing fail-closed
        // rejection before any element allocation.

        // 1. Tight byte limit of 5 unconditionally rejects any 6-byte input.
        let b0: u8 = kani::any();
        let allow_bom: bool = kani::any();
        let oversized = [b'<', b0, b'/', b'>', b' ', b' '];
        assert!(validate_xml_input_bytes_with_bom_policy(&oversized, 5, allow_bom).is_err());

        // 2. Non-UTF-8 2-byte sequences are unconditionally rejected fail-closed.
        let tail: u8 = kani::any();
        let bad_utf8 = [0xFF, tail];
        assert!(validate_xml_input_bytes_with_bom_policy(&bad_utf8, 5, allow_bom).is_err());

        // 3. Illegal ASCII control characters are rejected; legal ASCII `<a` passes input check.
        let ctrl: u8 = kani::any();
        kani::assume(ctrl < 0x80);
        let pair = [b'<', ctrl];
        let input_res = validate_xml_input_bytes_with_bom_policy(&pair, 3, allow_bom);
        assert_eq!(input_res.is_ok(), is_valid_xml_char(char::from(ctrl)));
        kani::cover!(input_res.is_ok());
        kani::cover!(input_res.is_err());

        // 4. BOM policy: leading UTF-8 BOM is rejected when `allow_bom == false` and accepted
        //    once when `allow_bom == true`; duplicate BOM is always rejected.
        let bom_ok = [0xEF, 0xBB, 0xBF, b'<', b'a'];
        assert_eq!(
            validate_xml_input_bytes_with_bom_policy(&bom_ok, 5, allow_bom).is_ok(),
            allow_bom
        );
        let dup_bom = [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF];
        assert!(validate_xml_input_bytes_with_bom_policy(&dup_bom, 6, allow_bom).is_err());

        // 4. Root-opening token guard unconditionally rejects missing `<`, `<!` (DOCTYPE/ENTITY/
        //    CDATA), and `<?` processing instructions, and NCNameStart accepts only ASCII
        //    alphabetic + `_` within the ASCII domain.
        let r0: u8 = kani::any();
        let r1: u8 = kani::any();
        kani::assume(r0 < 0x80 && r1 < 0x80);
        assert_eq!(
            is_xml_ncname_start(char::from(r1)),
            r1.is_ascii_alphabetic() || r1 == b'_'
        );
        let root_buf = [r0, r1];
        if let Ok(root_str) = std::str::from_utf8(&root_buf) {
            let tok_res = validate_xml_root_opening_token(root_str, 0);
            let expected_ok = r0 == b'<' && r1 != b'!' && r1 != b'?';
            assert_eq!(tok_res.is_ok(), expected_ok);
            kani::cover!(r0 != b'<');
            kani::cover!(r0 == b'<' && r1 == b'!');
            kani::cover!(r0 == b'<' && r1 == b'?');
            kani::cover!(tok_res.is_ok());
        }
    }
}
