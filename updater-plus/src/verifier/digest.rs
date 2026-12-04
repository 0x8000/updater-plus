use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use crate::{Error, Result};

#[derive(Clone, Copy)]
enum Sha256Format {
    Hex,
    Base64,
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    crate::blockmap::encode_hex(bytes)
}

fn parse_sha256_digest(expected: &str) -> Option<([u8; 32], Sha256Format)> {
    let body = strip_sha256_prefix(expected.trim());
    if body.len() == 64 {
        return decode_hex_32(body).map(|digest| (digest, Sha256Format::Hex));
    }
    if body.len() == 44 {
        let decoded = STANDARD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, Sha256Format::Base64));
    }
    if body.len() == 43 {
        let decoded = STANDARD_NO_PAD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, Sha256Format::Base64));
    }
    None
}

pub(crate) fn check_sha512(expected: &str, actual: String) -> Result<()> {
    let expected_trimmed = expected.trim();
    if actual == expected_trimmed {
        return Ok(());
    }
    Err(Error::ChecksumMismatch {
        expected: expected_trimmed.to_string(),
        actual,
    })
}

pub(crate) fn check_sha256(expected: &str, actual: [u8; 32]) -> Result<()> {
    let trimmed = expected.trim();
    let format = match parse_sha256_digest(trimmed) {
        Some((want, _)) if want == actual => return Ok(()),
        Some((_, format)) => format,
        None => Sha256Format::Hex,
    };
    let actual_formatted = match format {
        Sha256Format::Hex => encode_hex(&actual),
        Sha256Format::Base64 => STANDARD.encode(actual),
    };
    Err(Error::ChecksumMismatch {
        expected: trimmed.to_string(),
        actual: actual_formatted,
    })
}

fn strip_sha256_prefix(value: &str) -> &str {
    match value.as_bytes().get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case(b"sha256:") => value[7..].trim(),
        _ => value,
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
