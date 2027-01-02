use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{BlockMap, BlockMapFile};
use crate::Error;
use crate::chunker::ChunkerConfig;

mod hardening;

// Independent FIPS 180-4 SHA-256 / SHA-512 test vectors (computed outside `crown`).
const PAYLOAD_SHA512_B64: &str =
    "IfkqAamyK4/Re60IGn0SvbWCnCgO/qVw1+5ZnzVRs13oDcRmuJ0VCrkvxFEG44QhWdBJyMF0I2yXmt2Fo9ssKg==";
const PAYLOAD_SHA256_HEX: &str = "f7185d24593a290e4784b50a9736927b59d935aea5d112fafcd2c3304a1832ef";
const EMPTY_SHA512_B64: &str =
    "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ABC_SHA256_B64: &str = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
const ABC_SHA256_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_SHA512_B64: &str =
    "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==";
const ELECTRON_CHUNK_SHA256: [u8; 32] = [
    0x15, 0xd9, 0x8e, 0xa0, 0xa4, 0x4d, 0xc8, 0xf1, 0x6e, 0x62, 0x4b, 0x2d, 0x75, 0x5e, 0xe7, 0x5e,
    0xed, 0xc9, 0x1f, 0xa5, 0x38, 0xd5, 0xdb, 0x20, 0x80, 0x03, 0xdf, 0xd3, 0x82, 0xe8, 0x04, 0xdc,
];
const ELECTRON_CHUNK_SHA256_24_B64: &str = "FdmOoKRNyPFuYkstdV7nXu3JH6U41dsg";

struct ShortReader<'a> {
    data: &'a [u8],
    max_step: usize,
}

impl Read for ShortReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = buf.len().min(self.max_step).min(self.data.len());
        buf[..len].copy_from_slice(&self.data[..len]);
        self.data = &self.data[len..];
        Ok(len)
    }
}

#[test]
fn generates_and_roundtrips_gzipped_and_raw_json_v2_blockmap() {
    let payload: Vec<u8> = (0..180_000u32).map(|i| ((i * 31) % 251) as u8).collect();
    let config = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };

    let artifact = BlockMap::generate(payload.as_slice(), "file", config).expect("generate map");
    let streamed = BlockMap::generate(
        ShortReader {
            data: &payload,
            max_step: 1337,
        },
        "file",
        config,
    )
    .expect("generate via short reads");
    assert_eq!(streamed, artifact);

    assert_eq!(artifact.size, payload.len() as u64);
    assert_eq!(artifact.blockmap.total_size(), payload.len() as u64);
    assert_eq!(artifact.blockmap.version, "2");

    assert_eq!(artifact.sha512, PAYLOAD_SHA512_B64);
    assert_eq!(artifact.sha256, PAYLOAD_SHA256_HEX);

    let known = BlockMap::generate(b"abc".as_slice(), "file", ChunkerConfig::default())
        .expect("generate known vector");
    assert_eq!(known.blockmap.files[0].checksums, vec![ABC_SHA256_B64]);
    assert_eq!(known.blockmap.files[0].sizes, vec![3]);
    assert_eq!(known.sha512, ABC_SHA512_B64);
    assert_eq!(known.sha256, ABC_SHA256_HEX);

    let gzipped = artifact.blockmap.to_gzip_bytes().expect("gzip encode");
    assert!(gzipped.starts_with(&[0x1f, 0x8b]));
    let decoded = BlockMap::from_bytes(&gzipped).expect("gzip decode");
    assert_eq!(decoded, artifact.blockmap);

    let raw_json = serde_json::to_vec(&artifact.blockmap).expect("raw json");
    assert_eq!(
        BlockMap::from_bytes(&raw_json).expect("raw decode"),
        artifact.blockmap
    );

    let mut offset = 0usize;
    let file = &decoded.files[0];
    for (checksum, &size) in file.checksums.iter().zip(&file.sizes) {
        let slice = &payload[offset..offset + size as usize];
        assert!(BlockMap::verify_chunk(slice, checksum));
        offset += size as usize;
    }
    assert_eq!(offset, payload.len());
}

#[test]
fn verifies_electron_truncated_sha256_and_rejects_short_or_invalid_hashes() {
    let chunk = b"electron blockmap compatibility payload";
    assert!(BlockMap::verify_chunk(
        chunk,
        &STANDARD.encode(ELECTRON_CHUNK_SHA256)
    ));
    assert!(BlockMap::verify_chunk(chunk, ELECTRON_CHUNK_SHA256_24_B64));
    assert!(BlockMap::verify_chunk(
        chunk,
        &STANDARD.encode(&ELECTRON_CHUNK_SHA256[..16])
    ));
    assert!(!BlockMap::verify_chunk(
        b"tampered",
        ELECTRON_CHUNK_SHA256_24_B64
    ));
    assert!(!BlockMap::verify_chunk(chunk, ""));
    assert!(!BlockMap::verify_chunk(
        chunk,
        &STANDARD.encode(&ELECTRON_CHUNK_SHA256[..15])
    ));
    let mut oversized = [0u8; 33];
    oversized[..32].copy_from_slice(&ELECTRON_CHUNK_SHA256);
    assert!(!BlockMap::verify_chunk(chunk, &STANDARD.encode(oversized)));
    assert!(!BlockMap::verify_chunk(chunk, "not valid base64!!!"));
}

#[test]
fn rejects_corrupt_or_unsupported_blockmaps_with_typed_errors() {
    let bad_version = BlockMap {
        version: "1".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec!["abc".into()],
            sizes: vec![10],
        }],
    };
    assert!(matches!(
        bad_version.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("unsupported blockmap version")
    ));

    let empty_files = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![],
    };
    assert!(matches!(
        empty_files.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("no file entries")
    ));

    let mismatch = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec!["abc".into()],
            sizes: vec![10, 20],
        }],
    };
    assert!(matches!(
        mismatch.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("length mismatch")
    ));

    let zero_block = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec!["abc".into()],
            sizes: vec![0],
        }],
    };
    assert!(matches!(
        zero_block.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("zero-sized block")
    ));

    let overflow = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: u64::MAX - 5,
            checksums: vec!["abc".into()],
            sizes: vec![10],
        }],
    };
    assert!(matches!(
        overflow.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("overflow")
    ));

    let overlapping = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![
            BlockMapFile {
                name: "first".into(),
                offset: 0,
                checksums: vec!["abc".into()],
                sizes: vec![20],
            },
            BlockMapFile {
                name: "second".into(),
                offset: 10,
                checksums: vec!["def".into()],
                sizes: vec![10],
            },
        ],
    };
    assert!(matches!(
        overlapping.validate(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("overlaps")
    ));

    assert!(matches!(
        BlockMap::from_bytes(b"\x1f\x8bnot-valid-gzip"),
        Err(Error::Json(ref err)) if err.is_io()
    ));
    assert!(matches!(
        BlockMap::from_bytes(b"{not-valid-json"),
        Err(Error::Json(ref err)) if err.is_syntax() || err.is_eof()
    ));
    assert!(matches!(
        bad_version.to_gzip_bytes(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("unsupported blockmap version")
    ));
    assert!(matches!(
        BlockMap::from_bytes(br#"{"version":"1","files":[]}"#),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("unsupported blockmap version")
    ));

    // Gzip decompression bomb (> 64 MiB uncompressed) must be aborted safely.
    {
        use std::io::Write;
        let mut bomb = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        bomb.write_all(b"{\"version\":\"2\",\"pad\":\"")
            .expect("prefix");
        let chunk = vec![b'a'; 1024 * 1024];
        for _ in 0..65 {
            bomb.write_all(&chunk).expect("bomb chunk");
        }
        let bomb_bytes = bomb.finish().expect("finish bomb");
        assert!(bomb_bytes.len() < 256 * 1024);
        assert!(matches!(
            BlockMap::from_bytes(&bomb_bytes),
            Err(Error::InvalidBlockMap(ref msg)) if msg.contains("exceeds 64 MiB")
        ));
    }

    let empty_artifact =
        BlockMap::generate(&[][..], "file", ChunkerConfig::default()).expect("empty generate");
    assert_eq!(empty_artifact.size, 0);
    assert_eq!(empty_artifact.sha512, EMPTY_SHA512_B64);
    assert_eq!(empty_artifact.sha256, EMPTY_SHA256_HEX);
    assert_eq!(empty_artifact.blockmap.total_size(), 0);
    assert_eq!(empty_artifact.blockmap.block_count(), 0);
    assert!(empty_artifact.blockmap.files[0].checksums.is_empty());
}

#[test]
fn embeds_custom_chunker_config_and_omits_default_for_electron_compatibility() {
    let payload: Vec<u8> = (0..180_000u32)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 3)) & 0xff) as u8)
        .collect();

    let default_artifact =
        BlockMap::generate(payload.as_slice(), "file", ChunkerConfig::default()).expect("default");
    assert_eq!(default_artifact.blockmap.chunker, None);
    assert_eq!(
        default_artifact.blockmap.chunker_config(),
        ChunkerConfig::default()
    );
    let default_value = serde_json::to_value(&default_artifact.blockmap).expect("json value");
    assert!(
        default_value.get("chunker").is_none(),
        "default chunker config must be omitted from JSON for Electron v2 wire compatibility"
    );

    let custom = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };
    let custom_artifact =
        BlockMap::generate(payload.as_slice(), "file", custom).expect("custom chunker");
    assert_eq!(custom_artifact.blockmap.chunker, Some(custom));
    assert_eq!(custom_artifact.blockmap.chunker_config(), custom);
    assert_ne!(
        custom_artifact.blockmap.files[0].sizes, default_artifact.blockmap.files[0].sizes,
        "custom chunker must alter chunk boundaries"
    );
    assert!(
        custom_artifact.blockmap.files[0]
            .sizes
            .iter()
            .all(|&s| (s as usize) <= custom.max_size)
    );
    let custom_value = serde_json::to_value(&custom_artifact.blockmap).expect("custom json");
    assert_eq!(
        custom_value.get("chunker"),
        Some(&serde_json::json!({
            "minSize": custom.min_size,
            "avgSize": custom.avg_size,
            "maxSize": custom.max_size,
        }))
    );

    let encoded = custom_artifact.blockmap.to_gzip_bytes().expect("gzip");
    let decoded = BlockMap::from_bytes(&encoded).expect("decode");
    assert_eq!(decoded, custom_artifact.blockmap);
    assert_eq!(decoded.chunker_config(), custom);

    // Electron v2 blockmaps without a `chunker` field default to ChunkerConfig::default().
    let legacy_json = br#"{"version":"2","files":[{"name":"file","offset":0,"checksums":["ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="],"sizes":[3]}]}"#;
    let legacy = BlockMap::from_bytes(legacy_json).expect("legacy blockmap");
    assert_eq!(legacy.chunker, None);
    assert_eq!(legacy.chunker_config(), ChunkerConfig::default());

    // Explicit default chunker JSON still resolves to ChunkerConfig::default().
    let explicit_default = br#"{"version":"2","chunker":{"minSize":16384,"avgSize":65536,"maxSize":262144},"files":[{"name":"file","offset":0,"checksums":["ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="],"sizes":[3]}]}"#;
    let explicit = BlockMap::from_bytes(explicit_default).expect("explicit default chunker");
    assert_eq!(explicit.chunker_config(), ChunkerConfig::default());

    // Invalid embedded chunker parameters must fail both decode and gzip encode validation.
    let bad_chunker = br#"{"version":"2","chunker":{"minSize":512,"avgSize":16384,"maxSize":65536},"files":[{"name":"file","offset":0,"checksums":["ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="],"sizes":[3]}]}"#;
    assert!(matches!(
        BlockMap::from_bytes(bad_chunker),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("min_size")
    ));
    let mut invalid_map = custom_artifact.blockmap;
    invalid_map.chunker = Some(ChunkerConfig {
        min_size: 32 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    });
    assert!(matches!(
        invalid_map.to_gzip_bytes(),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("min_size <= avg_size")
    ));
}
