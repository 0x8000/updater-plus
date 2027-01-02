use std::io::Write;

#[cfg(feature = "engine")]
use base64::Engine;
#[cfg(feature = "engine")]
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;

use crate::Error;
use crate::blockmap::{BlockMap, BlockMapFile};
use crate::chunker::{ChunkerConfig, MAX_CHUNKER_BLOCK_SIZE};

#[test]
fn rejects_oversized_chunker_blocks_blank_checksums_sparse_offsets_and_corrupted_gzip_trailers() {
    // 1. ChunkerConfig::validate rejects max_size > 16 MiB (blocking multi-GiB scratch OOM).
    let huge_chunker = ChunkerConfig {
        min_size: 16 * 1024,
        avg_size: 64 * 1024,
        max_size: MAX_CHUNKER_BLOCK_SIZE + 1,
    };
    assert!(matches!(
        huge_chunker.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("max_size")
    ));
    assert!(matches!(
        BlockMap::generate(b"abc".as_slice(), "file", huge_chunker),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("max_size")
    ));

    // 2. BlockMap::validate rejects individual block sizes > 16 MiB.
    let huge_block = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec!["h1".into()],
            sizes: vec![(MAX_CHUNKER_BLOCK_SIZE as u32) + 1],
        }],
    };
    assert!(matches!(
        huge_block.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("block size")
    ));

    // 3. BlockMap::validate rejects empty/whitespace checksums.
    let blank_checksum = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec!["   ".into()],
            sizes: vec![128],
        }],
    };
    assert!(matches!(
        blank_checksum.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("empty block checksum")
    ));

    // 4. BlockMap::validate rejects multi-terabyte sparse artifact offsets.
    let sparse_exabyte = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 128 * 1024 * 1024 * 1024,
            checksums: vec!["h1".into()],
            sizes: vec![1024],
        }],
    };
    assert!(matches!(
        sparse_exabyte.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("maximum artifact size")
    ));

    // 5. BlockMap::total_size() saturates without panicking even on unvalidated overflow inputs.
    let unvalidated = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: u64::MAX - 4,
            checksums: vec!["a".into(), "b".into()],
            sizes: vec![u32::MAX, u32::MAX],
        }],
    };
    assert_eq!(unvalidated.total_size(), u64::MAX);

    // 6. Corrupted gzip CRC-32 trailer and trailing non-whitespace bytes after JSON `}` must fail.
    let valid_art =
        BlockMap::generate(b"hello world".as_slice(), "file", ChunkerConfig::default()).expect("g");
    let mut gz_bytes = valid_art.blockmap.to_gzip_bytes().expect("gzip");
    let crc_idx = gz_bytes.len() - 8;
    gz_bytes[crc_idx] ^= 0xFF;
    assert!(
        BlockMap::from_bytes(&gz_bytes).is_err(),
        "corrupted gzip CRC-32 trailer must be rejected"
    );

    let json_with_trailing = br#"{"version":"2","files":[{"name":"file","offset":0,"checksums":["h1"],"sizes":[5]}]}TRAILING_GARBAGE"#;
    let mut gz_trailing = GzEncoder::new(Vec::new(), Compression::fast());
    gz_trailing
        .write_all(json_with_trailing)
        .expect("write trailing");
    let gz_trailing_bytes = gz_trailing.finish().expect("finish");
    assert!(matches!(
        BlockMap::from_bytes(&gz_trailing_bytes),
        Err(Error::Json(ref err)) if err.is_syntax()
    ));

    let mut gz_concat_tail = valid_art.blockmap.to_gzip_bytes().expect("gzip");
    gz_concat_tail.extend_from_slice(b"EXTRA_TAIL");
    assert!(matches!(
        BlockMap::from_bytes(&gz_concat_tail),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("trailing")
    ));

    // 7. Constant-memory streaming chunk verifier matches in-memory verify_chunk across 64 KiB boundary.
    #[cfg(feature = "engine")]
    {
        let big_chunk: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let digest = STANDARD.encode(crown::hash::sha256::sum256(&big_chunk));
        let mut cursor = std::io::Cursor::new(&big_chunk);
        assert!(
            BlockMap::verify_chunk_reader(&mut cursor, big_chunk.len() as u64, &digest)
                .expect("stream verify")
        );
        let mut bad_cursor = std::io::Cursor::new(&big_chunk);
        assert!(
            !BlockMap::verify_chunk_reader(
                &mut bad_cursor,
                big_chunk.len() as u64,
                &STANDARD.encode([0xAAu8; 32]),
            )
            .expect("mismatch stream verify")
        );
    }
}
