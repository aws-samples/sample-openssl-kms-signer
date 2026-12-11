//! ASN.1 structure for the custom "KMS KEY" PEM.
//!
//! The "KMS KEY" PEM body is the DER encoding of:
//!
//! ```asn1
//! KmsKeyReference ::= SEQUENCE {
//!     version    INTEGER,                 -- KMS_KEY_REF_VERSION
//!     keyArn     UTF8String,              -- ARN of the HSM-resident key
//!     publicKey  SubjectPublicKeyInfo     -- public key itself
//! }
//! ```

/// The KMS KEY reference format version this provider emits.
pub const KMS_KEY_REF_VERSION: u64 = 1;
pub const SUPPORTED_KMS_KEY_REF_VERSIONS: &[u64] = &[KMS_KEY_REF_VERSION];

// DER identifier (tag) bytes for the universal types this module uses.
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_UTF8STRING: u8 = 0x0C;
const TAG_SEQUENCE: u8 = 0x30;

/// Encode a definite length in DER (short form < 128, else long form).
fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        // Minimal big-endian: skip leading zero octets (O(n), no shifting).
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let minimal = &bytes[start..];
        out.push(0x80 | minimal.len() as u8);
        out.extend_from_slice(minimal);
    }
}

/// Write a full TLV (tag, length, value) into `out`.
fn write_tlv(tag: u8, value: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    encode_len(value.len(), out);
    out.extend_from_slice(value);
}

/// Encode a non-negative integer as a DER INTEGER without leading 0x00 octets.
///
/// Note: `v >= 2^63` encodes (9 octets after the sign pad) but does not
/// round-trip - [`decode_kms_key_reference`] caps INTEGER content at 8 octets.
fn encode_uint(v: u64, out: &mut Vec<u8>) {
    let be = v.to_be_bytes();
    // Minimal big-endian: skip leading zero octets, but
    // keep at least one octet so that 0 encodes as a single 0x00.
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let minimal = &be[start..];
    if minimal[0] & 0x80 != 0 {
        // prepend 0x00 so the INTEGER stays positive.
        let mut bytes = Vec::with_capacity(minimal.len() + 1);
        bytes.push(0x00);
        bytes.extend_from_slice(minimal);
        write_tlv(TAG_INTEGER, &bytes, out);
    } else {
        write_tlv(TAG_INTEGER, minimal, out);
    }
}

/// Build the `KmsKeyReference` DER: `SEQUENCE { version, keyArn, spki }`.
/// `spki_der` is copied byte-for-byte (it is already a well-formed SPKI TLV).
pub fn encode_kms_key_reference(version: u64, arn: &str, spki_der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();

    encode_uint(version, &mut body);
    write_tlv(TAG_UTF8STRING, arn.as_bytes(), &mut body);
    // SPKI is itself a SEQUENCE TLV; append as-is.
    body.extend_from_slice(spki_der);

    let mut out = Vec::new();
    write_tlv(TAG_SEQUENCE, &body, &mut out);
    out
}

/// Encode a `KmsKeyReference` using the current format version ([`KMS_KEY_REF_VERSION`]).
pub fn encode_current(arn: &str, spki_der: &[u8]) -> Vec<u8> {
    encode_kms_key_reference(KMS_KEY_REF_VERSION, arn, spki_der)
}

/// A parsed TLV: tag, value slice, and total bytes consumed (header + value).
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    consumed: usize,
}

/// Read one DER TLV header + value from the front of `input`.
fn read_tlv(input: &[u8]) -> Option<Tlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first = input[1];
    // short form
    let (len, header_len) = if first < 0x80 {
        (first as usize, 2)

    // long form
    } else {
        // the number of length octets that follow
        let n = (first & 0x7f) as usize;
        // Reject indefinite length (n == 0) and a buffer too short to hold the
        // n length octets.
        if n == 0 || input.len() < 2 + n {
            return None;
        }
        let len_octets = &input[2..2 + n];
        // DER requires the minimal long form: no leading zero octet.
        if len_octets[0] == 0 {
            return None;
        }
        // If the length value does not fit in `usize` (a length field wider
        // than 8 octets on our 64-bit targets), `checked_mul`/`checked_add`
        // return None and `?` rejects it rather than wrapping.
        let mut len = 0usize;
        for &b in len_octets {
            len = len.checked_mul(256)?.checked_add(b as usize)?;
        }
        // DER requires the short form for lengths < 128; a long-form encoding
        // of such a value is non-minimal and therefore invalid.
        if len < 0x80 {
            return None;
        }
        (len, 2 + n)
    };
    let end = header_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some(Tlv {
        tag,
        value: &input[header_len..end],
        consumed: end,
    })
}

/// Decode a `KmsKeyReference` DER body into `(version, arn, spki_der)`.
/// Returns `None` on any structural mismatch (the caller falls back / errors).
pub fn decode_kms_key_reference(input: &[u8]) -> Option<(u64, String, Vec<u8>)> {
    let seq = read_tlv(input)?;
    if seq.tag != TAG_SEQUENCE {
        return None;
    }
    // Reject trailing data after the outer SEQUENCE: the whole input must be
    // exactly one TLV.
    if seq.consumed != input.len() {
        return None;
    }
    let body = seq.value;

    // version
    let ver_tlv = read_tlv(body)?;
    // Must be a non-empty INTEGER narrow enough to fit a u64.
    if ver_tlv.tag != TAG_INTEGER || ver_tlv.value.is_empty() || ver_tlv.value.len() > 8 {
        return None;
    }
    // Enforce DER-minimal INTEGER content: a leading 0x00 is permitted only to keep a value positive
    if ver_tlv.value.len() > 1 && ver_tlv.value[0] == 0x00 && ver_tlv.value[1] & 0x80 == 0 {
        return None;
    }
    // Version is non-negative by construction (produced by encode_uint); a
    // high top bit here would mean a negative INTEGER, which is not a valid
    // version.
    if ver_tlv.value[0] & 0x80 != 0 {
        return None;
    }
    let mut version: u64 = 0;
    for &b in ver_tlv.value {
        version = (version << 8) | b as u64;
    }
    let rest = &body[ver_tlv.consumed..];

    // keyArn
    let arn_tlv = read_tlv(rest)?;
    if arn_tlv.tag != TAG_UTF8STRING {
        return None;
    }
    let arn = std::str::from_utf8(arn_tlv.value).ok()?.to_string();
    let rest = &rest[arn_tlv.consumed..];

    // publicKey (SubjectPublicKeyInfo) - must be a SEQUENCE; return the full
    // TLV so it can be handed straight to the SPKI parser.
    let spki_tlv = read_tlv(rest)?;
    if spki_tlv.tag != TAG_SEQUENCE {
        return None;
    }
    // The SPKI must be the last field: no extra element after it
    if spki_tlv.consumed != rest.len() {
        return None;
    }
    let spki_full = rest[..spki_tlv.consumed].to_vec();
    Some((version, arn, spki_full))
}

/// Extract the raw encoded public key from a `SubjectPublicKeyInfo` DER blob.
/// Returns `None` on any structural mismatch.
pub fn spki_encoded_public_key(spki_der: &[u8]) -> Option<Vec<u8>> {
    let seq = read_tlv(spki_der)?;
    if seq.tag != TAG_SEQUENCE || seq.consumed != spki_der.len() {
        return None;
    }
    let body = seq.value;

    // algorithm AlgorithmIdentifier (a SEQUENCE) - skip over it.
    let alg = read_tlv(body)?;
    if alg.tag != TAG_SEQUENCE {
        return None;
    }
    let rest = &body[alg.consumed..];

    // subjectPublicKey BIT STRING - must be the final element (no trailing
    // bytes inside the SPKI body).
    let bits = read_tlv(rest)?;
    if bits.tag != TAG_BIT_STRING || bits.consumed != rest.len() {
        return None;
    }
    // BIT STRING content = <unused-bits octet> || <key bytes>. A public key is
    // byte-aligned, so the unused-bits octet must be 0x00 and there must be at
    // least one key byte after it.
    let content = bits.value;
    if content.len() < 2 || content[0] != 0x00 {
        return None;
    }
    Some(content[1..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Placeholder ARN (AWS documentation example).
    const TEST_ARN: &str =
        "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    // Fake SPKI: a SEQUENCE TLV with dummy content
    fn fake_spki(payload_len: usize) -> Vec<u8> {
        let inner = vec![0xABu8; payload_len];
        let mut out = Vec::new();
        write_tlv(TAG_SEQUENCE, &inner, &mut out);
        out
    }

    #[test]
    fn version_one_encodes_as_02_01_01() {
        // The INTEGER for version 1 is 02 01 01, and it is the first element
        // inside the outer SEQUENCE body.
        let der = encode_kms_key_reference(1, TEST_ARN, &fake_spki(4));
        // outer: 30 <len> <body>; body starts with the version INTEGER.
        let seq = read_tlv(&der).unwrap();
        assert_eq!(seq.tag, TAG_SEQUENCE);
        assert_eq!(&seq.value[..3], &[0x02, 0x01, 0x01]);
    }

    #[test]
    fn round_trip_short_form() {
        let arn = TEST_ARN;
        let spki = fake_spki(8);
        let der = encode_kms_key_reference(KMS_KEY_REF_VERSION, arn, &spki);
        let (ver, got_arn, got_spki) = decode_kms_key_reference(&der).unwrap();
        assert_eq!(ver, KMS_KEY_REF_VERSION);
        assert_eq!(got_arn, arn);
        assert_eq!(got_spki, spki);
    }

    #[test]
    fn round_trip_long_form_length() {
        // A large SPKI (like ML-DSA-87 ~2.6 KB) forces long-form lengths on
        // both the SPKI TLV and the outer SEQUENCE. Exercise that path.
        let arn = TEST_ARN;
        let spki = fake_spki(2600);
        let der = encode_kms_key_reference(1, arn, &spki);
        let (ver, got_arn, got_spki) = decode_kms_key_reference(&der).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(got_arn, arn);
        assert_eq!(got_spki, spki);
    }

    #[test]
    fn encode_len_boundaries() {
        // 127 is the largest short-form length; 128 needs long form (81 80).
        let mut short = Vec::new();
        encode_len(127, &mut short);
        assert_eq!(short, vec![0x7f]);

        let mut long = Vec::new();
        encode_len(128, &mut long);
        assert_eq!(long, vec![0x81, 0x80]);

        let mut long2 = Vec::new();
        encode_len(300, &mut long2);
        assert_eq!(long2, vec![0x82, 0x01, 0x2c]);
    }

    #[test]
    fn decode_rejects_garbage_and_truncation() {
        assert!(decode_kms_key_reference(&[]).is_none());
        assert!(decode_kms_key_reference(&[0x30]).is_none());
        // Claims a 10-byte body but supplies none.
        assert!(decode_kms_key_reference(&[0x30, 0x0a]).is_none());
        // Not a SEQUENCE at the top level.
        assert!(decode_kms_key_reference(&[0x02, 0x01, 0x01]).is_none());
    }

    #[test]
    fn decode_rejects_wrong_inner_tags() {
        // SEQUENCE whose first element is a UTF8String, not the INTEGER version.
        let mut body = Vec::new();
        write_tlv(TAG_UTF8STRING, b"nope", &mut body);
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn decode_rejects_non_sequence_spki() {
        // version + arn are well-formed, but the third element is an INTEGER
        // where an SPKI SEQUENCE is required.
        let mut body = Vec::new();
        encode_uint(1, &mut body);
        write_tlv(TAG_UTF8STRING, TEST_ARN.as_bytes(), &mut body);
        write_tlv(TAG_INTEGER, &[0x05], &mut body);
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn decode_rejects_structurally_malformed_spki() {
        // version + arn are well-formed and the publicKey field carries the
        // SEQUENCE tag (0x30) - so it is not caught by the wrong-tag check -
        // but the SPKI TLV is structurally broken: its length octet claims 5
        // content bytes while only 2 are present. read_tlv's bounds check
        // must reject it, so a PEM with malformed embedded ASN.1 fails at
        // decode and never reaches keymgmt_validate.
        let mut body = Vec::new();
        encode_uint(1, &mut body);
        write_tlv(TAG_UTF8STRING, TEST_ARN.as_bytes(), &mut body);
        // Hand-built bad SPKI: SEQUENCE, len=5, but only 2 value bytes follow.
        body.extend_from_slice(&[TAG_SEQUENCE, 0x05, 0xAB, 0xAB]);
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn decode_reads_higher_version_value() {
        // asn1.rs reads any version number; decoder.rs decides which ones are supported.
        let der = encode_kms_key_reference(7, TEST_ARN, &fake_spki(4));
        let (ver, _, _) = decode_kms_key_reference(&der).unwrap();
        assert_eq!(ver, 7);
    }

    #[test]
    fn decode_rejects_trailing_data_after_sequence() {
        // A fully valid KmsKeyReference with a single junk byte appended must
        // be rejected: the input must be exactly one TLV, nothing after it.
        let mut der = encode_kms_key_reference(1, TEST_ARN, &fake_spki(4));
        der.push(0x00);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn decode_rejects_smuggled_fourth_element() {
        // version + arn + spki are all well-formed, but a 4th element is
        // smuggled into the SEQUENCE body. It must not be silently dropped.
        let mut body = Vec::new();
        encode_uint(1, &mut body);
        write_tlv(TAG_UTF8STRING, TEST_ARN.as_bytes(), &mut body);
        body.extend_from_slice(&fake_spki(4));
        // Extra trailing element inside the body.
        write_tlv(TAG_INTEGER, &[0x2a], &mut body);
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn read_tlv_rejects_non_minimal_long_form_length() {
        // 81 05 encodes length 5 in long form where the short form (05) is
        // required; 82 00 05 has a leading zero length octet. Both are
        // non-minimal (BER, not DER) and must be rejected by read_tlv.
        assert!(read_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none());
        assert!(read_tlv(&[0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5]).is_none());
        // Sanity: the minimal short form of the same value parses.
        assert!(read_tlv(&[0x04, 0x05, 1, 2, 3, 4, 5]).is_some());
    }

    #[test]
    fn read_tlv_rejects_overwide_long_form_length() {
        // A minimal 9-octet length (`89 01 00...`) can't fit in a 64-bit usize, so the
        // checked_mul accumulation overflows and read_tlv returns None.
        let mut input = vec![0x04, 0x89]; // tag, long-form lead: 9 length octets
        input.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]); // 9-octet length
        assert!(read_tlv(&input).is_none());
    }

    #[test]
    fn decode_rejects_non_minimal_version_integer() {
        // Version 1 encoded non-minimally as 02 02 00 01 must be rejected even
        // though it would numerically read back as 1 and pass the version gate.
        let mut body = Vec::new();
        write_tlv(TAG_INTEGER, &[0x00, 0x01], &mut body); // non-minimal "1"
        write_tlv(TAG_UTF8STRING, TEST_ARN.as_bytes(), &mut body);
        body.extend_from_slice(&fake_spki(4));
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());

        // The canonical minimal encoding (02 01 01) is accepted.
        let ok = encode_kms_key_reference(1, TEST_ARN, &fake_spki(4));
        assert!(decode_kms_key_reference(&ok).is_some());
    }

    #[test]
    fn decode_rejects_negative_version_integer() {
        // An INTEGER with the high bit set is negative; a version is never
        // negative, so it must be rejected (not read as a large u64).
        let mut body = Vec::new();
        write_tlv(TAG_INTEGER, &[0x80], &mut body); // negative
        write_tlv(TAG_UTF8STRING, TEST_ARN.as_bytes(), &mut body);
        body.extend_from_slice(&fake_spki(4));
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert!(decode_kms_key_reference(&der).is_none());
    }

    #[test]
    fn round_trip_version_with_high_bit_uses_valid_padding() {
        // A value with its top bit set (e.g. 128 -> `00 80`) gets a 00 pad to stay
        // positive; the decoder must accept it. Up to 2^63 - 1 round-trips.
        for v in [
            128u64,
            255,
            256,
            0x8000,
            u64::from(u32::MAX),
            1u64 << 62,
            (1u64 << 63) - 1,
        ] {
            let der = encode_kms_key_reference(v, TEST_ARN, &fake_spki(4));
            let (got, _, _) = decode_kms_key_reference(&der).unwrap();
            assert_eq!(got, v, "round-trip failed for version {v}");
        }
    }

    #[test]
    fn decode_rejects_version_at_or_above_2_pow_63() {
        // Values >= 2^63 get a 00 pad that pushes the INTEGER to 9 content
        // octets, which the decoder rejects (> 8).
        for v in [1u64 << 63, u64::MAX] {
            let der = encode_kms_key_reference(v, TEST_ARN, &fake_spki(4));
            assert!(
                decode_kms_key_reference(&der).is_none(),
                "expected version {v} (>= 2^63) to be rejected"
            );
        }
    }

    #[test]
    fn decode_rejects_each_malformation() {
        // One case per reject branch: indefinite length, truncated long-form
        // header, empty and over-wide INTEGER, invalid UTF-8 ARN, and a
        // non-UTF8String ARN tag.
        let spki = fake_spki(4);
        let with = |ver: &[u8], arn_tag: u8, arn: &[u8]| {
            let mut b = Vec::new();
            write_tlv(TAG_INTEGER, ver, &mut b);
            write_tlv(arn_tag, arn, &mut b);
            b.extend_from_slice(&spki);
            let mut d = Vec::new();
            write_tlv(TAG_SEQUENCE, &b, &mut d);
            d
        };
        for (name, der) in [
            ("indefinite length", vec![0x30, 0x80, 0x00, 0x00]),
            ("truncated long-form header", vec![0x30, 0x82, 0x01]),
            (
                "empty INTEGER",
                with(&[], TAG_UTF8STRING, TEST_ARN.as_bytes()),
            ),
            (
                "9-octet INTEGER",
                with(&[0x01; 9], TAG_UTF8STRING, TEST_ARN.as_bytes()),
            ),
            (
                "invalid UTF-8 ARN",
                with(&[0x01], TAG_UTF8STRING, &[0xff, 0xfe]),
            ),
            (
                "PrintableString ARN",
                with(&[0x01], 0x13, TEST_ARN.as_bytes()),
            ),
        ] {
            assert!(
                decode_kms_key_reference(&der).is_none(),
                "{name} must be rejected"
            );
        }
        // Sanity: the same builder with valid inputs is accepted, so each
        // case above fails for its own reason, not the harness.
        assert!(
            decode_kms_key_reference(&with(&[0x01], TAG_UTF8STRING, TEST_ARN.as_bytes())).is_some()
        );
    }
}

#[cfg(test)]
mod spki_tests {
    use super::{TAG_BIT_STRING, TAG_SEQUENCE, spki_encoded_public_key, write_tlv};

    // Build a BIT STRING TLV with the given unused-bits octet and key bytes.
    fn bit_string(unused_bits: u8, key_bytes: &[u8]) -> Vec<u8> {
        let mut content = vec![unused_bits];
        content.extend_from_slice(key_bytes);
        let mut out = Vec::new();
        write_tlv(TAG_BIT_STRING, &content, &mut out);
        out
    }

    // Build a well-formed SPKI: SEQUENCE { AlgorithmIdentifier (SEQUENCE), subjectPublicKey (BIT STRING) }.
    fn spki(alg_body: &[u8], pubkey_bits: &[u8]) -> Vec<u8> {
        let mut alg = Vec::new();
        write_tlv(TAG_SEQUENCE, alg_body, &mut alg);
        let mut body = alg;
        body.extend_from_slice(pubkey_bits);
        let mut out = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut out);
        out
    }

    #[test]
    fn extracts_key_bytes_from_valid_spki() {
        let key = [0x04u8, 0xAA, 0xBB, 0xCC];
        let der = spki(&[0x06, 0x01, 0x2a], &bit_string(0x00, &key)); // alg = bogus OID
        assert_eq!(spki_encoded_public_key(&der), Some(key.to_vec()));
    }

    #[test]
    fn rejects_non_sequence_outer() {
        // Outer tag is BIT STRING, not SEQUENCE.
        let mut der = Vec::new();
        write_tlv(TAG_BIT_STRING, &[0x00, 0x01, 0x02], &mut der);
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_trailing_bytes_after_outer_sequence() {
        let key = [0x04u8, 0x11];
        let mut der = spki(&[0x06, 0x01, 0x2a], &bit_string(0x00, &key));
        der.push(0x00); // extra byte beyond the SEQUENCE TLV
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_non_sequence_algorithm_identifier() {
        // First inner element is an INTEGER, not the AlgorithmIdentifier SEQUENCE.
        let mut alg_as_int = Vec::new();
        write_tlv(0x02, &[0x01], &mut alg_as_int);
        let mut body = alg_as_int;
        body.extend_from_slice(&bit_string(0x00, &[0x04, 0x11]));
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_subject_public_key_not_bit_string() {
        // Final element is an OCTET STRING (0x04), not a BIT STRING.
        let mut alg = Vec::new();
        write_tlv(TAG_SEQUENCE, &[0x06, 0x01, 0x2a], &mut alg);
        let mut octet = Vec::new();
        write_tlv(0x04, &[0x00, 0x11], &mut octet);
        let mut body = alg;
        body.extend_from_slice(&octet);
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_trailing_bytes_after_bit_string_inside_body() {
        // A second element after the BIT STRING - the BIT STRING must be final.
        let mut alg = Vec::new();
        write_tlv(TAG_SEQUENCE, &[0x06, 0x01, 0x2a], &mut alg);
        let mut body = alg;
        body.extend_from_slice(&bit_string(0x00, &[0x04, 0x11]));
        body.extend_from_slice(&[0x05, 0x00]); // trailing NULL TLV
        let mut der = Vec::new();
        write_tlv(TAG_SEQUENCE, &body, &mut der);
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_nonzero_unused_bits() {
        // A byte-aligned public key must have an unused-bits octet of 0x00.
        let der = spki(&[0x06, 0x01, 0x2a], &bit_string(0x03, &[0x04, 0x11]));
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_bit_string_with_no_key_bytes() {
        // Content = just the unused-bits octet, no key bytes after it.
        let der = spki(&[0x06, 0x01, 0x2a], &bit_string(0x00, &[]));
        assert_eq!(spki_encoded_public_key(&der), None);
    }

    #[test]
    fn rejects_truncated_input() {
        assert_eq!(spki_encoded_public_key(&[]), None);
        assert_eq!(spki_encoded_public_key(&[0x30]), None); // tag only
        assert_eq!(spki_encoded_public_key(&[0x30, 0x05]), None); // claims 5 bytes, none follow
    }
}
