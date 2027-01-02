use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use crate::{Error, Result};

#[derive(Clone, Copy)]
enum DigestFormat {
    Hex,
    Base64,
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    crate::blockmap::encode_hex(bytes)
}

fn parse_sha512_digest(expected: &str) -> Option<([u8; 64], DigestFormat)> {
    let body = strip_digest_prefix(expected.trim(), "sha512");
    if body.len() == 128 {
        return decode_hex::<64>(body).map(|digest| (digest, DigestFormat::Hex));
    }
    if body.len() == 88 {
        let decoded = STANDARD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, DigestFormat::Base64));
    }
    if body.len() == 86 {
        let decoded = STANDARD_NO_PAD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, DigestFormat::Base64));
    }
    None
}

fn parse_sha256_digest(expected: &str) -> Option<([u8; 32], DigestFormat)> {
    let body = strip_digest_prefix(expected.trim(), "sha256");
    if body.len() == 64 {
        return decode_hex::<32>(body).map(|digest| (digest, DigestFormat::Hex));
    }
    if body.len() == 44 {
        let decoded = STANDARD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, DigestFormat::Base64));
    }
    if body.len() == 43 {
        let decoded = STANDARD_NO_PAD.decode(body).ok()?;
        return decoded
            .try_into()
            .ok()
            .map(|digest| (digest, DigestFormat::Base64));
    }
    None
}

pub(crate) fn check_sha512(expected: &str, actual: [u8; 64]) -> Result<()> {
    let trimmed = expected.trim();
    let format = match parse_sha512_digest(trimmed) {
        Some((want, _)) if want == actual => return Ok(()),
        Some((_, format)) => format,
        None => DigestFormat::Base64,
    };
    let actual_formatted = match format {
        DigestFormat::Hex => encode_hex(&actual),
        DigestFormat::Base64 => STANDARD.encode(actual),
    };
    Err(Error::ChecksumMismatch {
        expected: trimmed.to_string(),
        actual: actual_formatted,
    })
}

pub(crate) fn check_sha256(expected: &str, actual: [u8; 32]) -> Result<()> {
    let trimmed = expected.trim();
    let format = match parse_sha256_digest(trimmed) {
        Some((want, _)) if want == actual => return Ok(()),
        Some((_, format)) => format,
        None => DigestFormat::Hex,
    };
    let actual_formatted = match format {
        DigestFormat::Hex => encode_hex(&actual),
        DigestFormat::Base64 => STANDARD.encode(actual),
    };
    Err(Error::ChecksumMismatch {
        expected: trimmed.to_string(),
        actual: actual_formatted,
    })
}

fn strip_digest_prefix<'a>(value: &'a str, alg: &str) -> &'a str {
    let prefix_len = alg.len();
    if value.len() > prefix_len
        && value.as_bytes()[..prefix_len].eq_ignore_ascii_case(alg.as_bytes())
        && matches!(value.as_bytes()[prefix_len], b':' | b'-')
    {
        value[prefix_len + 1..].trim()
    } else {
        value
    }
}

fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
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
