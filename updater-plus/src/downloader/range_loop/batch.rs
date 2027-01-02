use crate::planner::ByteRange;
use crate::provider::RangePart;
use crate::session::RangeCoverage;
use crate::{Error, Result};

pub(crate) const MAX_SINGLE_RANGE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_MULTIPART_BATCH_BYTES: u64 = 8 * 1024 * 1024;

pub(crate) fn split_oversized_ranges(ranges: &[ByteRange], max_part_bytes: u64) -> Vec<ByteRange> {
    let cap = max_part_bytes.max(1);
    let mut out = Vec::with_capacity(ranges.len());
    for &range in ranges {
        let mut cursor = range.start;
        loop {
            let remaining = range.end - cursor + 1;
            if remaining <= cap {
                out.push(ByteRange {
                    start: cursor,
                    end: range.end,
                });
                break;
            }
            let slice_end = cursor + cap - 1;
            out.push(ByteRange {
                start: cursor,
                end: slice_end,
            });
            cursor = slice_end + 1;
        }
    }
    out
}

pub(crate) fn split_multipart_batches(
    ranges: &[ByteRange],
    max_count: usize,
    max_batch_bytes: u64,
) -> Vec<Vec<ByteRange>> {
    let count_cap = max_count.max(1);
    let byte_cap = max_batch_bytes.max(1);
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0u64;

    for &range in ranges {
        let len = range.len();
        if !current.is_empty()
            && (current.len() >= count_cap || current_bytes.saturating_add(len) > byte_cap)
        {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push(range);
        current_bytes = current_bytes.saturating_add(len);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

pub(crate) fn verify_parts_cover_requested(
    requested: &[ByteRange],
    parts: &[RangePart],
) -> Result<()> {
    let mut coverage = RangeCoverage::new(requested.to_vec());
    for part in parts {
        if part.end < part.start {
            return Err(Error::DifferentialTransfer(
                "range part end precedes start".into(),
            ));
        }
        let expected_len = (part.end - part.start)
            .checked_add(1)
            .ok_or_else(|| Error::DifferentialTransfer("range part length overflows u64".into()))?;
        if part.data.len() as u64 != expected_len {
            return Err(Error::DifferentialTransfer(format!(
                "range part byte length {} disagrees with span {}..={}",
                part.data.len(),
                part.start,
                part.end
            )));
        }
        coverage.record_write(part.start, expected_len);
    }
    if !coverage.is_complete() {
        return Err(Error::DifferentialTransfer(format!(
            "range response omitted {} requested byte(s)",
            coverage.remaining_bytes()
        )));
    }
    Ok(())
}
