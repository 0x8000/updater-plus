use std::io::{Cursor, Read, Write};

use updater_plus::zstd_stream::{MultiFrameZstdDecoder, is_zstd_magic};

use super::archive::{fastcdc_saved_percent, synthetic_binary_blob};
use crate::zstd_rsyncable::{RsyncableZstdWriter, ZstdFrameConfig, compress_solid_zstd};

/// Parses and validates the trailing RFC 8878 / Zstandard Seekable Format (`0x184D2A5E`) seek table,
/// returning `(compressed_size, decompressed_size)` for every frame in the archive.
pub(super) fn parse_zstd_seek_table(stream: &[u8]) -> Vec<(u32, u32)> {
    assert!(stream.len() >= 17, "stream too short for zstd seek table");
    let footer_start = stream.len() - 9;
    let num_frames = u32::from_le_bytes(stream[footer_start..footer_start + 4].try_into().unwrap());
    let descriptor = stream[footer_start + 4];
    let seek_magic = u32::from_le_bytes(
        stream[footer_start + 5..footer_start + 9]
            .try_into()
            .unwrap(),
    );
    assert_eq!(descriptor, 0x00, "unexpected seek table descriptor");
    assert_eq!(seek_magic, 0x8F92_EAB1, "invalid seekable footer magic");

    let entries_bytes = (num_frames as usize) * 8;
    let payload_len = entries_bytes + 9;
    let skippable_start = stream.len() - payload_len - 8;
    let skippable_magic = u32::from_le_bytes(
        stream[skippable_start..skippable_start + 4]
            .try_into()
            .unwrap(),
    );
    let declared_len = u32::from_le_bytes(
        stream[skippable_start + 4..skippable_start + 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        skippable_magic, 0x184D_2A5E,
        "expected seekable skippable magic"
    );
    assert_eq!(declared_len as usize, payload_len);

    let mut entries = Vec::with_capacity(num_frames as usize);
    let mut pos = skippable_start + 8;
    let mut compressed_sum = 0usize;
    for _ in 0..num_frames {
        let c_size = u32::from_le_bytes(stream[pos..pos + 4].try_into().unwrap());
        let d_size = u32::from_le_bytes(stream[pos + 4..pos + 8].try_into().unwrap());
        assert!(
            is_zstd_magic(&stream[compressed_sum..compressed_sum + 4]),
            "frame at offset {compressed_sum} must start with zstd frame magic"
        );
        compressed_sum += c_size as usize;
        entries.push((c_size, d_size));
        pos += 8;
    }
    assert_eq!(
        compressed_sum, skippable_start,
        "sum of seek table compressed frame sizes must equal offset of seek table"
    );
    entries
}

#[test]
fn zstd_frame_config_rejects_invalid_bounds() {
    assert!(
        ZstdFrameConfig {
            min_frame_size: 512,
            avg_frame_size: 4096,
            max_frame_size: 16384,
        }
        .validate()
        .is_err()
    );
    assert!(
        ZstdFrameConfig {
            min_frame_size: 65536,
            avg_frame_size: 32768,
            max_frame_size: 131072,
        }
        .validate()
        .is_err()
    );
    assert!(
        ZstdFrameConfig {
            min_frame_size: 32768,
            avg_frame_size: 131072,
            max_frame_size: 65536,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn rsyncable_zstd_roundtrips_with_multiframe_decoder_emits_valid_seek_table_and_localizes_edits() {
    let cfg = ZstdFrameConfig::default();

    let mut degenerate_single_symbol_literals = b"ABCDEABCDE".to_vec();
    degenerate_single_symbol_literals.extend(std::iter::repeat_n(0u8, 1_500));

    for sample in [
        Vec::new(),
        b"short-zstd-payload".to_vec(),
        b"ABCDEABCDE".to_vec(),
        degenerate_single_symbol_literals,
        vec![0u8; 96_000],
        synthetic_binary_blob(620_000, 42),
    ] {
        let mut writer = RsyncableZstdWriter::new(Vec::new(), cfg).expect("new zstd writer");
        writer.write_all(&sample).expect("write");
        let encoded = writer.finish().expect("finish");
        assert!(is_zstd_magic(&encoded), "output must carry zstd magic");

        let seek_entries = parse_zstd_seek_table(&encoded);
        assert!(!seek_entries.is_empty());
        let total_decompressed: usize = seek_entries.iter().map(|(_, d)| *d as usize).sum();
        assert_eq!(total_decompressed, sample.len());
        if sample.len() > cfg.max_frame_size {
            assert!(
                seek_entries.len() >= 3,
                "620 KiB stream must split into multiple independent zstd frames, got {}",
                seek_entries.len()
            );
            for &(_, d_len) in &seek_entries[..seek_entries.len() - 1] {
                assert!(
                    (cfg.min_frame_size..=cfg.max_frame_size).contains(&(d_len as usize)),
                    "non-final frame size {d_len} must stay within [{}, {}]",
                    cfg.min_frame_size,
                    cfg.max_frame_size
                );
            }
        }

        let mut decoded = Vec::new();
        MultiFrameZstdDecoder::new(Cursor::new(&encoded))
            .read_to_end(&mut decoded)
            .expect("MultiFrameZstdDecoder decode");
        assert_eq!(decoded, sample);
    }

    // Streaming write chunk-size invariance across fast-skip (32 KiB - 64 = 32704) boundary.
    let stream_sample = synthetic_binary_blob(220_000, 88);
    let mut one_shot = RsyncableZstdWriter::new(Vec::new(), cfg).expect("new");
    one_shot.write_all(&stream_sample).expect("write all");
    let one_shot_bytes = one_shot.finish().expect("finish");

    for step in [1usize, 63, 257, 32_703, 32_704, 32_705, 32_768] {
        let mut chunked = RsyncableZstdWriter::new(Vec::new(), cfg).expect("new chunked");
        for chunk in stream_sample.chunks(step) {
            chunked.write_all(chunk).expect("write chunk");
        }
        let chunked_bytes = chunked.finish().expect("finish chunked");
        assert_eq!(one_shot_bytes, chunked_bytes, "write step {step} diverged");
    }

    // Mid-stream insertion on realistic LZ77-compressible phrases (>=5-byte repeated tokens so zstd
    // emits FSE-compressed sequence tables + Huffman literals): Gear-windowed multi-frame zstd
    // recovers high FastCDC reuse while solid fixed-128 KiB-block zstd avalanches across block boundaries.
    let fine_cfg = ZstdFrameConfig {
        min_frame_size: 8 * 1024,
        avg_frame_size: 16 * 1024,
        max_frame_size: 64 * 1024,
    };
    let mut v1 = Vec::with_capacity(900_000);
    let mut lcg = 0x1357_9BDFu64;
    while v1.len() < 900_000 {
        lcg = lcg.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let token = (lcg >> 48) as u16;
        // 12-byte structured record with 8-byte recurring template + 4-byte varied payload.
        v1.extend_from_slice(&[
            b'R',
            b'E',
            b'C',
            (token & 0x0F) as u8,
            b'_',
            b'H',
            b'D',
            b'R',
            (token >> 8) as u8,
            (token & 0xFF) as u8,
            ((lcg >> 32) & 0xFF) as u8,
            ((lcg >> 24) & 0xFF) as u8,
        ]);
    }
    let mut v2 = Vec::with_capacity(v1.len() + 111);
    v2.extend_from_slice(&v1[..45_000]);
    v2.extend_from_slice(&[0xA5u8; 111]);
    v2.extend_from_slice(&v1[45_000..]);

    let encode_multi = |input: &[u8]| {
        let mut w = RsyncableZstdWriter::new(Vec::new(), fine_cfg).expect("new");
        w.write_all(input).expect("write");
        w.finish().expect("finish")
    };
    let encode_solid =
        |input: &[u8]| compress_solid_zstd(Cursor::new(input), Vec::new()).expect("solid compress");

    let solid_saved = fastcdc_saved_percent(&encode_solid(&v1), &encode_solid(&v2));
    let multi_saved = fastcdc_saved_percent(&encode_multi(&v1), &encode_multi(&v2));
    assert!(
        solid_saved < 15.0,
        "solid zstd with fixed 128 KiB blocks should avalanche on early odd-byte insertion, got {solid_saved:.2}%"
    );
    assert!(
        multi_saved > 80.0,
        "Gear-windowed multi-frame zstd must localize early insertion, got {multi_saved:.2}%"
    );
}
