use base64::Engine;
use base64::engine::general_purpose::STANDARD;

fn decode_hex<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return Err(format!(
            "expected {} hex chars, got {}",
            N * 2,
            trimmed.len()
        ));
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[idx * 2..idx * 2 + 2], 16)
            .map_err(|err| format!("invalid hex byte at {idx}: {err}"))?;
    }
    Ok(out)
}

pub(crate) fn run_keygen(seed_hex: &str) {
    let seed = decode_hex::<32>(seed_hex).expect("valid 32-byte seed hex");
    let public_key = crown::ed25519::public_from_secret(&seed);
    let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut pub_bin = Vec::with_capacity(42);
    pub_bin.extend_from_slice(b"Ed");
    pub_bin.extend_from_slice(&key_id);
    pub_bin.extend_from_slice(&public_key);
    let pubkey_text = format!(
        "untrusted comment: minisign public key\n{}",
        STANDARD.encode(&pub_bin)
    );
    println!(
        "{}",
        serde_json::json!({ "pubkey": STANDARD.encode(pubkey_text) })
    );
}

pub(crate) fn run_sign(seed_hex: &str, blake2b_hex: &str, trusted_comment: &str) {
    let seed = decode_hex::<32>(seed_hex).expect("valid 32-byte seed hex");
    let digest = decode_hex::<64>(blake2b_hex).expect("valid 64-byte blake2b hex");
    let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let sig_bytes = crown::ed25519::sign(&seed, &digest);
    let mut sig_bin = Vec::with_capacity(74);
    sig_bin.extend_from_slice(b"ED");
    sig_bin.extend_from_slice(&key_id);
    sig_bin.extend_from_slice(&sig_bytes);

    let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
    global_msg.extend_from_slice(&sig_bytes);
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_sig = crown::ed25519::sign(&seed, &global_msg);

    let sig_text = format!(
        "untrusted comment: minisign signature\n{}\ntrusted comment: {trusted_comment}\n{}",
        STANDARD.encode(&sig_bin),
        STANDARD.encode(global_sig),
    );
    println!(
        "{}",
        serde_json::json!({ "signature": STANDARD.encode(sig_text) })
    );
}
