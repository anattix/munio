//! Shared strict canonical ASN.1 DER cursor used across X.509 certificate signature-algorithm
//! inspection ([`crate::transport`]) and SPNEGO/Kerberos `Negotiate` token validation
//! ([`crate::auth`]).
//!
//! Enforces canonical DER encoding rules fail-closed without external FFI or recursion:
//! - Rejects high-tag-number form (`(tag & 0x1F) == 0x1F`);
//! - Rejects indefinite BER length (`0x80`);
//! - Rejects long-form lengths exceeding 4 octets (`num_octets > 4`);
//! - Rejects leading zero octets in long-form lengths;
//! - Rejects non-minimal long-form lengths (`value_len < 0x80`);
//! - Rejects truncated headers, truncated values, and trailing bytes when exact parsing is
//!   requested.

/// Failure classification returned by [`DerCursor`] on malformed or non-canonical ASN.1 DER input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DerError {
    /// Input ended before the tag byte of the next TLV.
    TruncatedTag,
    /// Tag uses unsupported high-tag-number form (`(tag & 0x1F) == 0x1F`).
    HighTagNumber,
    /// Input ended before the initial length byte.
    TruncatedLength,
    /// Indefinite BER length (`0x80`) is forbidden in canonical DER.
    IndefiniteLength,
    /// Long-form length uses more than 4 length octets.
    OversizedLengthOctets,
    /// Input ended before all long-form length octets could be read.
    TruncatedLongLength,
    /// Long-form length starts with a non-canonical leading `0x00` octet.
    LeadingZeroLength,
    /// Long-form length encodes a length `< 128` that must use short form.
    NonMinimalLongLength,
    /// Input ended before the declared value length could be read.
    TruncatedValue,
    /// Exact TLV parse left unconsumed trailing bytes.
    TrailingBytes,
    /// Decoded tag did not match the expected ASN.1 tag byte.
    UnexpectedTag,
}

impl DerError {
    /// Static human-readable diagnostic describing the canonical DER violation.
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::TruncatedTag => "truncated ASN.1 DER tag",
            Self::HighTagNumber => "unsupported high-tag-number ASN.1 DER tag",
            Self::TruncatedLength => "truncated ASN.1 DER length",
            Self::IndefiniteLength => "indefinite BER length is forbidden in canonical DER",
            Self::OversizedLengthOctets => "oversized ASN.1 DER long-form length octet count",
            Self::TruncatedLongLength => "truncated ASN.1 DER multi-byte length",
            Self::LeadingZeroLength => "non-canonical leading zero in ASN.1 DER length",
            Self::NonMinimalLongLength => "non-minimal ASN.1 DER multi-byte length encoding",
            Self::TruncatedValue => "truncated ASN.1 DER value",
            Self::TrailingBytes => "unexpected trailing bytes after ASN.1 DER element",
            Self::UnexpectedTag => "unexpected ASN.1 DER tag",
        }
    }
}

/// Minimal strict canonical ASN.1 DER TLV cursor over an immutable byte slice.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DerCursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    /// Create a cursor positioned at the start of `input`.
    #[must_use]
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// Returns `true` when all input bytes have been consumed.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    /// Borrow the unconsumed tail of the input slice.
    #[must_use]
    pub(crate) fn remaining(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    /// Peek at the next tag byte without advancing the cursor.
    #[must_use]
    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Read one canonical DER TLV, returning `(tag, full_tlv_bytes, value_bytes)`.
    pub(crate) fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), DerError> {
        let start = self.pos;
        let tag = *self.input.get(self.pos).ok_or(DerError::TruncatedTag)?;
        if (tag & 0x1F) == 0x1F {
            return Err(DerError::HighTagNumber);
        }
        self.pos += 1;

        let len_first = *self.input.get(self.pos).ok_or(DerError::TruncatedLength)?;
        self.pos += 1;

        let value_len = if len_first < 0x80 {
            usize::from(len_first)
        } else if len_first == 0x80 {
            return Err(DerError::IndefiniteLength);
        } else {
            let num_octets = usize::from(len_first & 0x7F);
            if num_octets > 4 {
                return Err(DerError::OversizedLengthOctets);
            }
            let len_end = self
                .pos
                .checked_add(num_octets)
                .ok_or(DerError::TruncatedLongLength)?;
            let len_bytes = self
                .input
                .get(self.pos..len_end)
                .ok_or(DerError::TruncatedLongLength)?;
            if len_bytes[0] == 0 {
                return Err(DerError::LeadingZeroLength);
            }
            self.pos = len_end;
            let mut be = [0u8; 4];
            be[4 - len_bytes.len()..].copy_from_slice(len_bytes);
            let acc = u32::from_be_bytes(be);
            if acc < 0x80 {
                return Err(DerError::NonMinimalLongLength);
            }
            usize::try_from(acc).map_err(|_| DerError::TruncatedValue)?
        };

        let end = self
            .pos
            .checked_add(value_len)
            .ok_or(DerError::TruncatedValue)?;
        let value = self
            .input
            .get(self.pos..end)
            .ok_or(DerError::TruncatedValue)?;
        self.pos = end;
        Ok((tag, &self.input[start..end], value))
    }

    /// Read one canonical DER TLV whose tag must equal `expected_tag`, returning
    /// `(full_tlv_bytes, value_bytes)`.
    pub(crate) fn read_expected(
        &mut self,
        expected_tag: u8,
    ) -> Result<(&'a [u8], &'a [u8]), DerError> {
        let (tag, tlv, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(DerError::UnexpectedTag);
        }
        Ok((tlv, val))
    }

    /// Parse one canonical DER TLV that must consume the entirety of `input`, returning
    /// `(tag, value_bytes)`.
    pub(crate) fn parse_exact_tlv(input: &'a [u8]) -> Result<(u8, &'a [u8]), DerError> {
        let mut cursor = Self::new(input);
        let (tag, _tlv, val) = cursor.read_tlv()?;
        if !cursor.is_empty() {
            return Err(DerError::TrailingBytes);
        }
        Ok((tag, val))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_cursor_parses_short_and_long_canonical_tlvs_and_tracks_remaining() {
        let short_two = [0x04u8, 0x02, 0xAA, 0xBB, 0x05, 0x00];
        let mut c = DerCursor::new(&short_two);
        assert!(!c.is_empty());
        assert_eq!(c.peek_tag(), Some(0x04));
        assert_eq!(c.remaining(), &short_two);
        assert_eq!(c.read_tlv(), Ok((0x04, &short_two[..4], &short_two[2..4])));
        assert_eq!(c.remaining(), &[0x05, 0x00]);
        assert_eq!(c.peek_tag(), Some(0x05));
        assert_eq!(c.read_expected(0x05), Ok((&short_two[4..6], &[][..])));
        assert!(c.is_empty());
        assert_eq!(c.peek_tag(), None);
        assert_eq!(c.remaining(), &[]);
        assert_eq!(c.read_tlv(), Err(DerError::TruncatedTag));

        // Exact 127-byte short-form boundary.
        let mut short_127 = vec![0x04u8, 0x7F];
        short_127.extend_from_slice(&[0x11u8; 127]);
        assert_eq!(
            DerCursor::parse_exact_tlv(&short_127),
            Ok((0x04, &short_127[2..]))
        );

        // Exact 128-byte 1-octet long-form boundary.
        let mut long_128 = vec![0x04u8, 0x81, 0x80];
        long_128.extend_from_slice(&[0x22u8; 128]);
        assert_eq!(
            DerCursor::parse_exact_tlv(&long_128),
            Ok((0x04, &long_128[3..]))
        );

        // 2-octet long-form boundary (256 bytes).
        let mut long_256 = vec![0x04u8, 0x82, 0x01, 0x00];
        long_256.extend_from_slice(&[0x33u8; 256]);
        assert_eq!(
            DerCursor::parse_exact_tlv(&long_256),
            Ok((0x04, &long_256[4..]))
        );

        // Exact 4-octet long-form header passes length-octet count check (4 <= 4) and fails on
        // truncated value rather than OversizedLengthOctets.
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x84, 0x01, 0x00, 0x00, 0x00]),
            Err(DerError::TruncatedValue)
        );
    }

    #[test]
    fn der_cursor_rejects_every_malformed_and_non_canonical_form() {
        assert_eq!(DerCursor::parse_exact_tlv(&[]), Err(DerError::TruncatedTag));
        for high_tag in [0x1Fu8, 0x3F, 0x5F, 0x7F, 0x9F, 0xBF, 0xDF, 0xFF] {
            assert_eq!(
                DerCursor::parse_exact_tlv(&[high_tag, 0x00]),
                Err(DerError::HighTagNumber)
            );
        }
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30]),
            Err(DerError::TruncatedLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x80, 0x00, 0x00]),
            Err(DerError::IndefiniteLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05]),
            Err(DerError::OversizedLengthOctets)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x82, 0x01]),
            Err(DerError::TruncatedLongLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x81, 0x00]),
            Err(DerError::LeadingZeroLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x82, 0x00, 0x80]),
            Err(DerError::LeadingZeroLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x81, 0x7F]),
            Err(DerError::NonMinimalLongLength)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x30, 0x03, 0xAA, 0xBB]),
            Err(DerError::TruncatedValue)
        );
        assert_eq!(
            DerCursor::parse_exact_tlv(&[0x05, 0x00, 0x00]),
            Err(DerError::TrailingBytes)
        );

        let mut c = DerCursor::new(&[0x05, 0x00]);
        assert_eq!(c.read_expected(0x06), Err(DerError::UnexpectedTag));

        let variants = [
            DerError::TruncatedTag,
            DerError::HighTagNumber,
            DerError::TruncatedLength,
            DerError::IndefiniteLength,
            DerError::OversizedLengthOctets,
            DerError::TruncatedLongLength,
            DerError::LeadingZeroLength,
            DerError::NonMinimalLongLength,
            DerError::TruncatedValue,
            DerError::TrailingBytes,
            DerError::UnexpectedTag,
        ];
        for (i, &a) in variants.iter().enumerate() {
            assert!(!a.message().is_empty());
            for &b in &variants[i + 1..] {
                assert_ne!(a.message(), b.message());
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_der_cursor_read_tlv_canonical_and_no_panic() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = &buf[..len];

        let mut cursor = DerCursor::new(slice);
        let res = cursor.read_tlv();
        if let Ok((tag, tlv, val)) = res {
            assert_ne!(tag & 0x1F, 0x1F);
            assert!(tlv.len() >= 2);
            assert!(tlv.len() <= slice.len());
            assert_eq!(tlv[0], tag);
            assert_eq!(tlv.len() + cursor.remaining().len(), slice.len());
            // For any <= 8-byte input, canonical DER permits only short-form lengths (0..=6).
            assert!(tlv[1] < 0x80);
            assert_eq!(usize::from(tlv[1]), val.len());
            assert_eq!(tlv.len(), 2 + val.len());
            kani::cover!(val.is_empty());
            kani::cover!(!val.is_empty());
            kani::cover!(!cursor.is_empty());
        } else {
            kani::cover!(true);
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn kani_der_cursor_rejects_malformed_and_parse_exact_consumes_all() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = &buf[..len];

        let mut cursor = DerCursor::new(slice);
        let tlv_res = cursor.read_tlv();
        let exact_res = DerCursor::parse_exact_tlv(slice);

        if len >= 1 && (slice[0] & 0x1F) == 0x1F {
            assert_eq!(tlv_res, Err(DerError::HighTagNumber));
            assert_eq!(exact_res, Err(DerError::HighTagNumber));
            kani::cover!(true);
        } else if len >= 2 && slice[1] == 0x80 {
            assert_eq!(tlv_res, Err(DerError::IndefiniteLength));
            assert_eq!(exact_res, Err(DerError::IndefiniteLength));
            kani::cover!(true);
        } else if len >= 2 && slice[1] > 0x80 && (slice[1] & 0x7F) > 4 {
            assert_eq!(tlv_res, Err(DerError::OversizedLengthOctets));
            assert_eq!(exact_res, Err(DerError::OversizedLengthOctets));
            kani::cover!(true);
        } else if len >= 3 && slice[1] == 0x81 && slice[2] == 0x00 {
            assert_eq!(tlv_res, Err(DerError::LeadingZeroLength));
            assert_eq!(exact_res, Err(DerError::LeadingZeroLength));
            kani::cover!(true);
        } else if len >= 3 && slice[1] == 0x81 && slice[2] < 0x80 {
            assert_eq!(tlv_res, Err(DerError::NonMinimalLongLength));
            assert_eq!(exact_res, Err(DerError::NonMinimalLongLength));
            kani::cover!(true);
        }

        match tlv_res {
            Ok((tag, _tlv, val)) if cursor.is_empty() => {
                assert_eq!(exact_res, Ok((tag, val)));
                kani::cover!(true);
            }
            Ok(_) => {
                assert_eq!(exact_res, Err(DerError::TrailingBytes));
                kani::cover!(true);
            }
            Err(err) => {
                assert_eq!(exact_res, Err(err));
            }
        }
    }
}
