use std::io::{Cursor, ErrorKind, Read};

use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::{MultiFrameZstdDecoder, is_zstd_magic};

fn make_skippable_frame(magic_low_nibble: u8, payload: &[u8]) -> Vec<u8> {
    let magic = 0x184D_2A50u32 | u32::from(magic_low_nibble & 0x0F);
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&magic.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn detects_standard_and_skippable_zstd_magic_headers() {
    assert!(is_zstd_magic(&[0x28, 0xB5, 0x2F, 0xFD]));
    assert!(is_zstd_magic(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01]));
    for nibble in 0u8..=0x0F {
        let skippable = make_skippable_frame(nibble, b"seek");
        assert!(
            is_zstd_magic(&skippable),
            "skippable magic nibble {nibble:#x} must match"
        );
    }
    assert!(!is_zstd_magic(&[]));
    assert!(!is_zstd_magic(&[0x28, 0xB5, 0x2F]));
    assert!(!is_zstd_magic(&[0x1F, 0x8B, 0x08, 0x00]));
    assert!(!is_zstd_magic(&[0x50, 0x4B, 0x03, 0x04]));
    assert!(!is_zstd_magic(&[0x4F, 0x2A, 0x4D, 0x18]));
    assert!(!is_zstd_magic(&[0x60, 0x2A, 0x4D, 0x18]));
}

#[test]
fn decodes_multi_block_multi_frame_empty_and_skippable_zstd_streams() {
    // >300 KiB exceeds the 128 KiB zstd block limit so multi-block streaming is exercised.
    let part1: Vec<u8> = (0..310_000u32)
        .map(|i| ((i.wrapping_mul(13) ^ (i >> 5)) % 251) as u8)
        .collect();
    let part2 = b"second-frame-payload-after-skippable".to_vec();
    let part3: Vec<u8> = vec![0xAA; 12_345];

    let single = compress_to_vec(Cursor::new(&part1), CompressionLevel::Fastest);
    let mut single_out = Vec::new();
    MultiFrameZstdDecoder::new(Cursor::new(&single))
        .read_to_end(&mut single_out)
        .expect("decode multi-block single frame");
    assert_eq!(single_out, part1);

    // Concatenated multi-frame + 0-byte zstd frame + leading, interleaved, and trailing skippable frames.
    let mut combined = Vec::new();
    combined.extend_from_slice(&make_skippable_frame(0x0, b"leading-meta"));
    combined.extend_from_slice(&single);
    combined.extend_from_slice(&compress_to_vec(
        Cursor::new(&[][..]),
        CompressionLevel::Fastest,
    ));
    combined.extend_from_slice(&make_skippable_frame(0xE, b"interleaved-seek-hint"));
    combined.extend_from_slice(&compress_to_vec(
        Cursor::new(&part2),
        CompressionLevel::Fastest,
    ));
    combined.extend_from_slice(&compress_to_vec(
        Cursor::new(&part3),
        CompressionLevel::Fastest,
    ));
    combined.extend_from_slice(&make_skippable_frame(0xE, b"seek-table-footer"));

    let mut expected = Vec::with_capacity(part1.len() + part2.len() + part3.len());
    expected.extend_from_slice(&part1);
    expected.extend_from_slice(&part2);
    expected.extend_from_slice(&part3);

    // Read in small odd chunks (137 bytes) including a 0-length read to exercise state transitions.
    let mut decoder = MultiFrameZstdDecoder::new(Cursor::new(&combined));
    assert_eq!(decoder.read(&mut []).expect("zero read"), 0);
    let mut actual = Vec::new();
    let mut buf = [0u8; 137];
    loop {
        let n = decoder.read(&mut buf).expect("chunked read");
        if n == 0 {
            break;
        }
        actual.extend_from_slice(&buf[..n]);
    }
    assert_eq!(actual, expected);

    // Stream containing only a skippable frame yields empty output cleanly.
    let skippable_only = make_skippable_frame(0x1, b"only-metadata");
    let mut empty_out = Vec::new();
    MultiFrameZstdDecoder::new(Cursor::new(&skippable_only))
        .read_to_end(&mut empty_out)
        .expect("skippable-only stream");
    assert!(empty_out.is_empty());
}

#[test]
fn rejects_empty_truncated_checksum_corrupted_and_trailing_garbage_streams() {
    let empty_err = MultiFrameZstdDecoder::new(Cursor::new(Vec::<u8>::new()))
        .read_to_end(&mut Vec::new())
        .expect_err("empty stream must fail");
    assert_eq!(empty_err.kind(), ErrorKind::UnexpectedEof);

    let mut truncated_skippable = make_skippable_frame(0x2, b"12345678");
    truncated_skippable.truncate(truncated_skippable.len() - 3);
    let skip_err = MultiFrameZstdDecoder::new(Cursor::new(&truncated_skippable))
        .read_to_end(&mut Vec::new())
        .expect_err("truncated skippable frame must fail");
    assert_eq!(skip_err.kind(), ErrorKind::UnexpectedEof);

    let valid = compress_to_vec(
        Cursor::new(b"checksummed-payload"),
        CompressionLevel::Fastest,
    );

    // Flipping the last byte corrupts the RFC 8878 4-byte content checksum trailer.
    let mut bad_checksum = valid.clone();
    *bad_checksum.last_mut().expect("non-empty") ^= 0x01;
    let cksum_err = MultiFrameZstdDecoder::new(Cursor::new(&bad_checksum))
        .read_to_end(&mut Vec::new())
        .expect_err("corrupted content checksum must fail");
    assert_eq!(cksum_err.kind(), ErrorKind::InvalidData);
    assert!(
        cksum_err.to_string().contains("checksum mismatch"),
        "unexpected error: {cksum_err}"
    );

    // Truncating a standard frame body/trailer must fail with InvalidData.
    let truncated_body = &valid[..valid.len() - 5];
    let trunc_err = MultiFrameZstdDecoder::new(Cursor::new(truncated_body))
        .read_to_end(&mut Vec::new())
        .expect_err("truncated zstd frame must fail");
    assert_eq!(trunc_err.kind(), ErrorKind::InvalidData);

    // Trailing non-zstd bytes after a valid frame must fail with InvalidData.
    let mut trailing_garbage = valid;
    trailing_garbage.extend_from_slice(b"NOT_ZSTD");
    let corrupt_err = MultiFrameZstdDecoder::new(Cursor::new(&trailing_garbage))
        .read_to_end(&mut Vec::new())
        .expect_err("corrupt trailing bytes after valid frame must fail");
    assert_eq!(corrupt_err.kind(), ErrorKind::InvalidData);
}
