use lazy_regex::regex_captures;

use crate::{Error, Result};

#[cfg(test)]
mod tests;

/// Parsed slice extracted from a single-range or `multipart/byteranges` HTTP 206 response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteRangePart {
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Inclusive ending byte offset.
    pub end: u64,
    /// Exact payload bytes for `[start..=end]`.
    pub data: Vec<u8>,
}

/// Parses RFC 9110 `Content-Range` headers and `multipart/byteranges` HTTP 206 payloads.
pub struct ByteRangeParser;

impl ByteRangeParser {
    /// Extracts the boundary token from a `multipart/byteranges; boundary=...` header.
    pub fn extract_boundary(content_type: &str) -> Option<String> {
        // Matches multipart/byteranges headers with quoted or unquoted boundary parameters:
        // - `multipart/byteranges; boundary=3d6b6a416f9b5`
        // - `multipart/byteranges; boundary="abc-123_XYZ"`
        // - `MULTIPART/BYTERANGES; charset=utf-8; boundary=boundary_token`
        regex_captures!(
            r#"(?i)multipart/byteranges\b.*?\bboundary=(?:"([^"]+)"|([^\s;]+))"#,
            content_type
        )
        .and_then(|(_, quoted, bare)| {
            let token = if quoted.is_empty() { bare } else { quoted };
            (!token.trim().is_empty()).then(|| token.to_string())
        })
    }

    /// Parses a `Content-Range` header into `(start, end)` inclusive byte offsets.
    pub fn parse_content_range(header: &str) -> Result<(u64, u64)> {
        // Matches RFC 9110 byte Content-Range headers:
        // - `bytes 0-1023/4096`
        // - `bytes 100-200/*`
        let Some((_, start_str, end_str, total_str)) =
            regex_captures!(r"(?i)^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", header)
        else {
            return Err(Error::DifferentialTransfer(format!(
                "invalid Content-Range header '{header}'"
            )));
        };
        let start: u64 = start_str
            .parse()
            .map_err(|_| Error::DifferentialTransfer("invalid Content-Range start".into()))?;
        let end: u64 = end_str
            .parse()
            .map_err(|_| Error::DifferentialTransfer("invalid Content-Range end".into()))?;
        if end < start {
            return Err(Error::DifferentialTransfer(
                "Content-Range end precedes start".into(),
            ));
        }
        (end - start).checked_add(1).ok_or_else(|| {
            Error::DifferentialTransfer("Content-Range length overflows u64".into())
        })?;
        if total_str != "*" {
            let total: u64 = total_str
                .parse()
                .map_err(|_| Error::DifferentialTransfer("invalid Content-Range total".into()))?;
            if end >= total {
                return Err(Error::DifferentialTransfer(format!(
                    "Content-Range end {end} exceeds or equals complete length {total}"
                )));
            }
        }
        Ok((start, end))
    }

    /// Splits a `multipart/byteranges` body into validated [`ByteRangePart`] entries.
    pub fn parse_multipart(body: &[u8], boundary: &str) -> Result<Vec<ByteRangePart>> {
        if boundary.trim().is_empty() {
            return Err(Error::DifferentialTransfer(
                "multipart/byteranges boundary must not be empty".into(),
            ));
        }
        let delimiter = format!("--{boundary}");
        let delimiter_bytes = delimiter.as_bytes();
        let mut parts = Vec::new();
        let mut cursor = Self::find_opening_boundary(body, delimiter_bytes).ok_or_else(|| {
            Error::DifferentialTransfer("multipart/byteranges missing opening boundary".into())
        })?;

        loop {
            cursor += delimiter_bytes.len();
            if body[cursor..].starts_with(b"--") {
                let after_close = &body[cursor + 2..];
                if !after_close.is_empty()
                    && !after_close.starts_with(b"\r\n")
                    && !after_close.starts_with(b"\n")
                {
                    return Err(Error::DifferentialTransfer(
                        "malformed closing multipart boundary".into(),
                    ));
                }
                break;
            }
            if body[cursor..].starts_with(b"\r\n") {
                cursor += 2;
            } else if body[cursor..].starts_with(b"\n") {
                cursor += 1;
            } else {
                return Err(Error::DifferentialTransfer(
                    "malformed newline after multipart boundary".into(),
                ));
            }

            let (header_end, separator_len) =
                Self::find_header_end(body, cursor).ok_or_else(|| {
                    Error::DifferentialTransfer("multipart part missing header terminator".into())
                })?;
            let header_text = std::str::from_utf8(&body[cursor..header_end]).map_err(|_| {
                Error::DifferentialTransfer("multipart part headers are not UTF-8".into())
            })?;
            let (start, end) = Self::extract_part_content_range(header_text)?;
            let expected_len_u64 = (end - start).checked_add(1).ok_or_else(|| {
                Error::DifferentialTransfer("multipart part length overflows u64".into())
            })?;
            let expected_len = usize::try_from(expected_len_u64).map_err(|_| {
                Error::DifferentialTransfer("multipart part length overflows usize".into())
            })?;

            let data_start = header_end + separator_len;
            let data_end = data_start.checked_add(expected_len).ok_or_else(|| {
                Error::DifferentialTransfer("multipart part offset overflow".into())
            })?;
            if data_end > body.len() {
                return Err(Error::DifferentialTransfer(
                    "multipart part truncated before expected Content-Range length".into(),
                ));
            }

            parts.push(ByteRangePart {
                start,
                end,
                data: body[data_start..data_end].to_vec(),
            });

            cursor = Self::expect_next_boundary(body, delimiter_bytes, data_end)?;
        }

        if parts.is_empty() {
            return Err(Error::DifferentialTransfer(
                "multipart/byteranges contained no parts".into(),
            ));
        }
        Ok(parts)
    }

    fn find_opening_boundary(body: &[u8], delimiter: &[u8]) -> Option<usize> {
        let mut search_from = 0usize;
        while let Some(pos) = Self::find_subslice(body, delimiter, search_from) {
            let at_line_start = pos == 0 || body[pos - 1] == b'\n';
            let after = &body[pos + delimiter.len()..];
            let valid_suffix = after.starts_with(b"\r\n")
                || after.starts_with(b"\n")
                || after.starts_with(b"--\r\n")
                || after.starts_with(b"--\n")
                || after == b"--";
            if at_line_start && valid_suffix {
                return Some(pos);
            }
            search_from = pos + 1;
        }
        None
    }

    fn expect_next_boundary(body: &[u8], delimiter: &[u8], data_end: usize) -> Result<usize> {
        let tail = &body[data_end..];
        let nl_len = if tail.starts_with(b"\r\n") {
            2
        } else if tail.starts_with(b"\n") {
            1
        } else {
            return Err(Error::DifferentialTransfer(
                "multipart/byteranges missing closing boundary".into(),
            ));
        };
        if tail[nl_len..].starts_with(delimiter) {
            Ok(data_end + nl_len)
        } else {
            Err(Error::DifferentialTransfer(
                "multipart/byteranges missing closing boundary".into(),
            ))
        }
    }

    fn extract_part_content_range(headers: &str) -> Result<(u64, u64)> {
        // Matches a Content-Range header line inside a multipart/byteranges part:
        // - `Content-Range: bytes 0-15/1024`
        // - `content-range: bytes 100-199/*`
        let Some((_, value)) = regex_captures!(r"(?im)^content-range:\s*([^\r\n]+)$", headers)
        else {
            return Err(Error::DifferentialTransfer(
                "multipart part missing Content-Range header".into(),
            ));
        };
        Self::parse_content_range(value)
    }

    fn find_header_end(haystack: &[u8], start: usize) -> Option<(usize, usize)> {
        let crlf = Self::find_subslice(haystack, b"\r\n\r\n", start).map(|pos| (pos, 4));
        let lf = Self::find_subslice(haystack, b"\n\n", start).map(|pos| (pos, 2));
        match (crlf, lf) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
        if needle.is_empty() || start + needle.len() > haystack.len() {
            return None;
        }
        haystack[start..]
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|offset| start + offset)
    }
}
