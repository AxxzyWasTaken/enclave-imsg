//! iMessage Name & Photo Sharing (`com.apple.messages.nicknames`, Public DB).
//!
//! Implements Apple Platform Security nickname key derivation and authenticated
//! field decryption:
//! - `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")` deriving
//!   three independent keys (`key1` field encryption, `key2` field HMAC,
//!   `key3` record HMAC).
//! - Per-field `HMAC-SHA256(key2, field_name || iv || ciphertext)` verification
//!   followed by AES-CTR decryption.
//! - `IMNickname` bplist / `NSKeyedArchiver` decoding (`firstName`, `lastName`,
//!   `avatar` image bytes) and public CloudKit record retrieval.

use crate::anisette::AnisetteProvider;
use crate::cloudkit::CloudKitClient;
use crate::error::{IMessageError, Result};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Read as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// HKDF info label defined by Apple Platform Security for shared nicknames.
pub const NICKNAMES_HKDF_INFO: &[u8] = b"nicknames";

/// CloudKit Public database default zone name.
const PUBLIC_DEFAULT_ZONE: &str = "_defaultZone";

/// CloudKit Public database default owner name.
const PUBLIC_DEFAULT_OWNER: &str = "_defaultOwner";

/// Maximum shared avatar payload size accepted (10 MiB).
const MAX_AVATAR_BYTES: usize = 10 * 1024 * 1024;

/// Decoded iMessage shared name and photo payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedNickname {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub avatar_bytes: Option<Vec<u8>>,
}

/// Three 128-bit keys derived from `nk` via
/// `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NicknameKeys {
    /// Field AES-128-CTR encryption key (`okm[0..16]`).
    pub key1: [u8; 16],
    /// Field HMAC-SHA256 authentication key (`okm[16..32]`).
    pub key2: [u8; 16],
    /// Record-level HMAC-SHA256 authentication key (`okm[32..48]`).
    pub key3: [u8; 16],
}

/// Three 256-bit keys derived from `nk` via
/// `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")` (fallback for
/// 256-bit key schedules).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NicknameKeys256 {
    /// Field AES-256-CTR encryption key (`okm[0..32]`).
    pub key1: [u8; 32],
    /// Field HMAC-SHA256 authentication key (`okm[32..64]`).
    pub key2: [u8; 32],
    /// Record-level HMAC-SHA256 authentication key (`okm[64..96]`).
    pub key3: [u8; 32],
}

/// RFC 5869 HKDF-HMAC-SHA256 extract + expand.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let effective_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let mut extract = <HmacSha256 as Mac>::new_from_slice(effective_salt)
        .expect("HMAC-SHA256 accepts any key size");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk)
            .expect("HMAC-SHA256 accepts 32-byte PRK");
        expand.update(&prev);
        expand.update(info);
        expand.update(&[counter]);
        let block = expand.finalize().into_bytes();
        let take = (out_len - okm.len()).min(block.len());
        okm.extend_from_slice(&block[..take]);
        prev = block.to_vec();
        counter = counter.wrapping_add(1);
    }
    okm
}

/// Derive Apple's three 16-byte nickname keys `(key1, key2, key3)` from `nk`.
pub fn derive_nickname_keys(record_key: &[u8]) -> Result<NicknameKeys> {
    if record_key.is_empty() {
        return Err(IMessageError::Crypto(
            "nickname record key must not be empty".into(),
        ));
    }
    let mut okm = hkdf_sha256(b"", record_key, NICKNAMES_HKDF_INFO, 48);
    let mut key1 = [0u8; 16];
    let mut key2 = [0u8; 16];
    let mut key3 = [0u8; 16];
    key1.copy_from_slice(&okm[0..16]);
    key2.copy_from_slice(&okm[16..32]);
    key3.copy_from_slice(&okm[32..48]);
    okm.zeroize();
    Ok(NicknameKeys { key1, key2, key3 })
}

/// Derive three 32-byte nickname keys `(key1, key2, key3)` from `nk`.
pub fn derive_nickname_keys_256(record_key: &[u8]) -> Result<NicknameKeys256> {
    if record_key.is_empty() {
        return Err(IMessageError::Crypto(
            "nickname record key must not be empty".into(),
        ));
    }
    let mut okm = hkdf_sha256(b"", record_key, NICKNAMES_HKDF_INFO, 96);
    let mut key1 = [0u8; 32];
    let mut key2 = [0u8; 32];
    let mut key3 = [0u8; 32];
    key1.copy_from_slice(&okm[0..32]);
    key2.copy_from_slice(&okm[32..64]);
    key3.copy_from_slice(&okm[64..96]);
    okm.zeroize();
    Ok(NicknameKeys256 { key1, key2, key3 })
}

/// Compute `HMAC-SHA256(key2, field_name || iv || ciphertext)`.
pub fn compute_field_hmac(key2: &[u8], field_name: &str, iv: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key2).expect("HMAC-SHA256 accepts any key size");
    mac.update(field_name.as_bytes());
    mac.update(iv);
    mac.update(ciphertext);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn iv_to_ctr_block(iv: &[u8]) -> Result<[u8; 16]> {
    match iv.len() {
        12 => {
            let mut blk = [0u8; 16];
            blk[..12].copy_from_slice(iv);
            Ok(blk)
        }
        16 => {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(iv);
            Ok(blk)
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported nickname AES-CTR IV length {other} (expected 12 or 16)"
        ))),
    }
}

fn increment_be_128(ctr: &mut [u8; 16]) {
    for b in ctr.iter_mut().rev() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            break;
        }
    }
}

fn aes_ctr_xor(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut ctr = iv_to_ctr_block(iv)?;
    let mut out = Vec::with_capacity(data.len());
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new(GenericArray::from_slice(key));
            for chunk in data.chunks(16) {
                let mut ks = GenericArray::clone_from_slice(&ctr);
                cipher.encrypt_block(&mut ks);
                for (b, k) in chunk.iter().zip(ks.iter()) {
                    out.push(b ^ k);
                }
                increment_be_128(&mut ctr);
            }
        }
        32 => {
            let cipher = aes::Aes256::new(GenericArray::from_slice(key));
            for chunk in data.chunks(16) {
                let mut ks = GenericArray::clone_from_slice(&ctr);
                cipher.encrypt_block(&mut ks);
                for (b, k) in chunk.iter().zip(ks.iter()) {
                    out.push(b ^ k);
                }
                increment_be_128(&mut ctr);
            }
        }
        other => {
            return Err(IMessageError::Crypto(format!(
                "unsupported AES key length {other}"
            )));
        }
    }
    Ok(out)
}

/// Encrypt a nickname field under `keys` (128-bit AES-CTR + HMAC-SHA256 tag over
/// `field_name || iv || ciphertext`), returning `(ciphertext, tag_32)`.
pub fn encrypt_nickname_field(
    keys: &NicknameKeys,
    field_name: &str,
    iv: &[u8; 12],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let ciphertext = aes_ctr_xor(&keys.key1, iv, plaintext)?;
    let tag = compute_field_hmac(&keys.key2, field_name, iv, &ciphertext);
    Ok((ciphertext, tag))
}

/// Verify `HMAC-SHA256(key2, field_name || iv || ciphertext)` (supporting full
/// 32-byte or truncated 16-byte tags) and decrypt `ciphertext` with AES-CTR.
pub fn decrypt_nickname_field(
    keys: &NicknameKeys,
    field_name: &str,
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    if tag.len() != 32 && tag.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "invalid nickname HMAC tag length {} (expected 16 or 32)",
            tag.len()
        )));
    }
    let expected = compute_field_hmac(&keys.key2, field_name, iv, ciphertext);
    if !ct_eq(&expected[..tag.len()], tag) {
        return Err(IMessageError::Crypto(format!(
            "nickname field '{field_name}' HMAC verification failed"
        )));
    }
    aes_ctr_xor(&keys.key1, iv, ciphertext)
}

/// Decrypt a nickname field trying the standard 128-bit HKDF split first and
/// falling back to the 256-bit HKDF split if its HMAC authenticates.
pub fn decrypt_nickname_field_with_key(
    record_key: &[u8],
    field_name: &str,
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    let keys128 = derive_nickname_keys(record_key)?;
    if let Ok(pt) = decrypt_nickname_field(&keys128, field_name, iv, ciphertext, tag) {
        return Ok(pt);
    }
    if tag.len() != 32 && tag.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "invalid nickname HMAC tag length {}",
            tag.len()
        )));
    }
    let keys256 = derive_nickname_keys_256(record_key)?;
    let expected = compute_field_hmac(&keys256.key2, field_name, iv, ciphertext);
    if !ct_eq(&expected[..tag.len()], tag) {
        return Err(IMessageError::Crypto(format!(
            "nickname field '{field_name}' HMAC verification failed"
        )));
    }
    aes_ctr_xor(&keys256.key1, iv, ciphertext)
}

/// Parse an `IMNickname` bplist (flat plist dictionary or `NSKeyedArchiver`
/// archive) into a [`SharedNickname`].
pub fn parse_nickname_bplist(raw: &[u8]) -> Result<SharedNickname> {
    let expanded = crate::nsarchive::expand_root(raw)
        .or_else(|_| {
            plist::from_bytes::<plist::Value>(raw)
                .map_err(|e| IMessageError::Plist(format!("nickname bplist: {e}")))
        })?;
    let dict = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("nickname payload is not a plist dictionary".into()))?;

    let mut first_name = dict
        .get("firstName")
        .or_else(|| dict.get("fn"))
        .or_else(|| dict.get("first_name"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut last_name = dict
        .get("lastName")
        .or_else(|| dict.get("ln"))
        .or_else(|| dict.get("last_name"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if first_name.is_none() && last_name.is_none() {
        if let Some(display) = dict
            .get("displayName")
            .or_else(|| dict.get("display_name"))
            .or_else(|| dict.get("name"))
            .and_then(plist::Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some((first, rest)) = display.split_once(char::is_whitespace) {
                let first = first.trim();
                let rest = rest.trim();
                if !first.is_empty() {
                    first_name = Some(first.to_owned());
                }
                if !rest.is_empty() {
                    last_name = Some(rest.to_owned());
                }
            } else {
                first_name = Some(display.to_owned());
            }
        }
    }
    let avatar_bytes = extract_avatar_from_plist_dict(dict);

    Ok(SharedNickname {
        first_name,
        last_name,
        avatar_bytes,
    })
}

fn extract_avatar_from_plist_dict(dict: &plist::Dictionary) -> Option<Vec<u8>> {
    for key in ["avatar", "avatarImage", "avatarData", "imageData", "av", "image"] {
        let Some(val) = dict.get(key) else { continue };
        if let Some(bytes) = extract_bytes_from_value(val, 0) {
            if !bytes.is_empty() && bytes.len() <= MAX_AVATAR_BYTES {
                return Some(bytes);
            }
        }
    }
    None
}

fn extract_bytes_from_value(val: &plist::Value, depth: usize) -> Option<Vec<u8>> {
    if depth >= 8 {
        return None;
    }
    if let Some(b) = val.as_data() {
        return (!b.is_empty() && b.len() <= MAX_AVATAR_BYTES).then(|| b.to_vec());
    }
    if let Some(d) = val.as_dictionary() {
        for k in ["imageData", "avatarData", "data", "NS.data", "bytes", "image", "avatar"] {
            if let Some(sub) = d.get(k) {
                if let Some(b) = extract_bytes_from_value(sub, depth + 1) {
                    return Some(b);
                }
            }
        }
    }
    None
}

/// Detect the image [`crate::mmcs::MediaTypeInfo`] of shared nickname avatar
/// bytes (PNG, JPEG, HEIC, GIF, WebP).
pub fn detect_avatar_media_type(bytes: &[u8]) -> Option<crate::mmcs::MediaTypeInfo> {
    let info = crate::mmcs::detect_media_type_from_bytes(bytes)?;
    info.mime_type.starts_with("image/").then_some(info)
}

/// Unpack a cipher-field blob encoded either as an Apple bplist dictionary
/// (`c`/`cipherData`, `i`/`IV`, `t`/`tag`) or packed `iv(12) || ct || tag(32|16)`.
fn decrypt_cipher_blob(record_key: &[u8], field_name: &str, blob: &[u8]) -> Result<Vec<u8>> {
    if let Ok(val) = plist::from_bytes::<plist::Value>(blob) {
        if let Some(d) = val.as_dictionary() {
            let ct = d
                .get("c")
                .or_else(|| d.get("cipherData"))
                .or_else(|| d.get("ciphertext"))
                .and_then(plist::Value::as_data);
            let iv = d
                .get("i")
                .or_else(|| d.get("IV"))
                .or_else(|| d.get("iv"))
                .and_then(plist::Value::as_data);
            let tag = d
                .get("t")
                .or_else(|| d.get("tag"))
                .or_else(|| d.get("hmac"))
                .and_then(plist::Value::as_data);
            if let (Some(ct), Some(iv), Some(tag)) = (ct, iv, tag) {
                return decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag);
            }
        }
    }
    // Packed binary fallback: 12-byte IV || ciphertext || 32-byte (or 16-byte) tag.
    if blob.len() >= 12 + 32 {
        let iv = &blob[..12];
        let ct = &blob[12..blob.len() - 32];
        let tag = &blob[blob.len() - 32..];
        if let Ok(pt) = decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag) {
            return Ok(pt);
        }
    }
    if blob.len() >= 12 + 16 {
        let iv = &blob[..12];
        let ct = &blob[12..blob.len() - 16];
        let tag = &blob[blob.len() - 16..];
        return decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag);
    }
    Err(IMessageError::Crypto(format!(
        "unrecognized encrypted nickname field layout for '{field_name}'"
    )))
}

fn looks_like_image(bytes: &[u8]) -> bool {
    detect_avatar_media_type(bytes).is_some()
}

fn fetch_public_asset_bytes(asset: &crate::cloudkit_proto::Asset) -> Option<Vec<u8>> {
    if let Some(inline) = asset
        .data
        .as_deref()
        .filter(|d| !d.is_empty() && d.len() <= MAX_AVATAR_BYTES)
    {
        return Some(inline.to_vec());
    }
    let url = asset
        .download_base_url
        .as_deref()
        .or(asset.content_base_url.as_deref())?;
    if crate::mmcs::validate_apple_mmcs_url(url, false).is_err() {
        return None;
    }
    let auth_header = asset
        .signature
        .as_deref()
        .zip(asset.download_token.as_deref())
        .filter(|(sig, tok)| !sig.is_empty() && !tok.is_empty())
        .map(|(sig, tok)| format!("{} {}", hex::encode(sig), tok));
    let agent = crate::tls::apple_no_redirect_agent();
    let resp = crate::mmcs::call_with_retry("nickname avatar asset GET", || {
        let mut req = agent.get(url);
        if let Some(ref auth) = auth_header {
            req = req.set("X-Apple-mmcs-Auth", auth);
        }
        req.call()
    })
    .ok()?;
    let mut raw = Vec::new();
    resp.into_reader()
        .take((MAX_AVATAR_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.is_empty() || raw.len() > MAX_AVATAR_BYTES {
        return None;
    }
    Some(raw)
}

fn extract_avatar_iv_tag_only(bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let v = plist::from_bytes::<plist::Value>(bytes).ok()?;
    let d = v.as_dictionary()?;
    // A separate-asset IV/tag descriptor carries `i`/`IV` and `t`/`tag` without inline ciphertext.
    let has_ct = d.contains_key("c") || d.contains_key("cipherData") || d.contains_key("ciphertext");
    if has_ct {
        return None;
    }
    let iv = d
        .get("i")
        .or_else(|| d.get("IV"))
        .or_else(|| d.get("iv"))
        .and_then(plist::Value::as_data)?;
    let tag = d
        .get("t")
        .or_else(|| d.get("tag"))
        .or_else(|| d.get("hmac"))
        .and_then(plist::Value::as_data)?;
    Some((iv.to_vec(), tag.to_vec()))
}

/// Decode and authenticate a CloudKit public nickname [`crate::cloudkit_proto::Record`]
/// offline (using inline asset bytes when present, without performing network I/O).
///
/// Fails closed (`Err(IMessageError::Crypto(...))`) when encrypted fields are present
/// and every decryption/HMAC verification attempt fails.
pub fn decode_nickname_record(
    record: &crate::cloudkit_proto::Record,
    record_key: &[u8],
) -> Result<SharedNickname> {
    decode_nickname_record_with_fetcher(record, record_key, |asset| {
        asset
            .data
            .as_deref()
            .filter(|d| !d.is_empty() && d.len() <= MAX_AVATAR_BYTES)
            .map(|d| d.to_vec())
    })
}

fn decode_nickname_record_with_fetcher<F>(
    record: &crate::cloudkit_proto::Record,
    record_key: &[u8],
    mut fetch_asset: F,
) -> Result<SharedNickname>
where
    F: FnMut(&crate::cloudkit_proto::Asset) -> Option<Vec<u8>>,
{
    let _ = derive_nickname_keys(record_key)?;

    let mut nick = SharedNickname::default();
    let mut avatar_iv_tag: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut avatar_asset_raw: Option<Vec<u8>> = None;
    let mut encrypted_attempts = 0usize;
    let mut encrypted_successes = 0usize;
    let mut last_crypto_err: Option<IMessageError> = None;

    for field in &record.record_field {
        let fname = field
            .identifier
            .as_ref()
            .and_then(|id| id.name.as_deref())
            .unwrap_or("");
        let Some(val) = &field.value else { continue };

        if let Some(bytes) = val.bytes_value.as_deref().filter(|b| !b.is_empty()) {
            match fname {
                "encryptedData" | "publicData" | "nicknameData" | "data" => {
                    encrypted_attempts += 1;
                    match decrypt_cipher_blob(record_key, fname, bytes) {
                        Ok(pt) => {
                            encrypted_successes += 1;
                            if let Ok(parsed) = parse_nickname_bplist(&pt) {
                                if nick.first_name.is_none() {
                                    nick.first_name = parsed.first_name;
                                }
                                if nick.last_name.is_none() {
                                    nick.last_name = parsed.last_name;
                                }
                                if nick.avatar_bytes.is_none() {
                                    nick.avatar_bytes = parsed.avatar_bytes;
                                }
                            }
                        }
                        Err(e) => {
                            last_crypto_err = Some(e);
                        }
                    }
                }
                "firstName" => {
                    encrypted_attempts += 1;
                    match decrypt_cipher_blob(record_key, "firstName", bytes) {
                        Ok(pt) => {
                            encrypted_successes += 1;
                            if let Ok(s) = std::str::from_utf8(&pt) {
                                let t = s.trim();
                                if !t.is_empty() {
                                    nick.first_name = Some(t.to_owned());
                                }
                            }
                        }
                        Err(e) => {
                            last_crypto_err = Some(e);
                        }
                    }
                }
                "lastName" => {
                    encrypted_attempts += 1;
                    match decrypt_cipher_blob(record_key, "lastName", bytes) {
                        Ok(pt) => {
                            encrypted_successes += 1;
                            if let Ok(s) = std::str::from_utf8(&pt) {
                                let t = s.trim();
                                if !t.is_empty() {
                                    nick.last_name = Some(t.to_owned());
                                }
                            }
                        }
                        Err(e) => {
                            last_crypto_err = Some(e);
                        }
                    }
                }
                "avatar" | "avatarData" => {
                    if let Some(iv_tag) = extract_avatar_iv_tag_only(bytes) {
                        avatar_iv_tag = Some(iv_tag);
                    } else {
                        encrypted_attempts += 1;
                        match decrypt_cipher_blob(record_key, fname, bytes) {
                            Ok(pt) => {
                                encrypted_successes += 1;
                                if !pt.is_empty() && pt.len() <= MAX_AVATAR_BYTES {
                                    nick.avatar_bytes = Some(pt);
                                }
                            }
                            Err(e) => {
                                last_crypto_err = Some(e);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(asset) = &val.asset_value {
            if fname.to_ascii_lowercase().contains("avatar") || avatar_asset_raw.is_none() {
                avatar_asset_raw = fetch_asset(asset);
            }
        }
    }

    if nick.avatar_bytes.is_none() {
        if let Some(raw_asset) = avatar_asset_raw {
            if raw_asset.len() <= MAX_AVATAR_BYTES {
                if let Some((iv, tag)) = avatar_iv_tag {
                    encrypted_attempts += 1;
                    match decrypt_nickname_field_with_key(
                        record_key, "avatar", &iv, &raw_asset, &tag,
                    ) {
                        Ok(pt) if !pt.is_empty() && pt.len() <= MAX_AVATAR_BYTES => {
                            encrypted_successes += 1;
                            nick.avatar_bytes = Some(pt);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            last_crypto_err = Some(e);
                        }
                    }
                } else if let Ok(pt) = decrypt_cipher_blob(record_key, "avatar", &raw_asset) {
                    encrypted_successes += 1;
                    if !pt.is_empty() && pt.len() <= MAX_AVATAR_BYTES {
                        nick.avatar_bytes = Some(pt);
                    }
                } else if (encrypted_attempts == 0 || encrypted_successes > 0)
                    && looks_like_image(&raw_asset)
                {
                    nick.avatar_bytes = Some(raw_asset);
                }
            }
        }
    }

    if encrypted_attempts > 0 && encrypted_successes == 0 {
        return Err(last_crypto_err.unwrap_or_else(|| {
            IMessageError::Crypto("all encrypted nickname fields failed authentication".into())
        }));
    }

    Ok(nick)
}

/// Fetch and decrypt a peer's shared iMessage name and photo from the public
/// `com.apple.messages.nicknames` CloudKit database.
///
/// Missing, expired, or unauthenticated public records return an `Err` cleanly
/// without panicking.
pub fn fetch_shared_nickname(
    ck_public: &CloudKitClient,
    anisette: &mut dyn AnisetteProvider,
    record_id: &str,
    record_key: &[u8],
) -> Result<SharedNickname> {
    let trimmed_id = record_id.trim();
    if trimmed_id.is_empty() {
        return Err(IMessageError::CloudKit(
            "nickname record_id must not be empty".into(),
        ));
    }
    let _ = derive_nickname_keys(record_key)?;

    let (record, _bundled) = ck_public.fetch_record_with_assets(
        anisette,
        PUBLIC_DEFAULT_ZONE,
        PUBLIC_DEFAULT_OWNER,
        trimmed_id,
        true,
    )?;

    decode_nickname_record_with_fetcher(&record, record_key, fetch_public_asset_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_hmac_aes_ctr_roundtrip_and_tamper_rejection() {
        let nk = [0x42u8; 16];
        let keys = derive_nickname_keys(&nk).unwrap();
        // Distinct keys from HKDF expansion
        assert_ne!(keys.key1, keys.key2);
        assert_ne!(keys.key2, keys.key3);
        assert_ne!(keys.key1, keys.key3);

        let iv = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C];
        let plaintext = b"Alice Appleseed - multi-block AES-CTR payload test 0123456789abcdef";
        let (ct, tag) = encrypt_nickname_field(&keys, "firstName", &iv, plaintext).unwrap();
        assert_ne!(ct.as_slice(), plaintext.as_slice());

        // Full 32-byte tag succeeds
        let pt = decrypt_nickname_field(&keys, "firstName", &iv, &ct, &tag).unwrap();
        assert_eq!(pt, plaintext);

        // Truncated 16-byte tag succeeds
        let pt16 = decrypt_nickname_field(&keys, "firstName", &iv, &ct, &tag[..16]).unwrap();
        assert_eq!(pt16, plaintext);

        // Wrong field_name is rejected
        assert!(decrypt_nickname_field(&keys, "lastName", &iv, &ct, &tag).is_err());

        // Tampered ciphertext is rejected
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt_nickname_field(&keys, "firstName", &iv, &bad_ct, &tag).is_err());

        // Tampered IV is rejected
        let mut bad_iv = iv;
        bad_iv[11] ^= 0x80;
        assert!(decrypt_nickname_field(&keys, "firstName", &bad_iv, &ct, &tag).is_err());

        // Tampered tag is rejected
        let mut bad_tag = tag;
        bad_tag[0] ^= 0xFF;
        assert!(decrypt_nickname_field(&keys, "firstName", &iv, &ct, &bad_tag).is_err());
    }

    #[test]
    fn nickname_bplist_and_cipher_blob_roundtrip() {
        let mut dict = plist::Dictionary::new();
        dict.insert("firstName".into(), plist::Value::String("Jane".into()));
        dict.insert("lastName".into(), plist::Value::String("Doe".into()));
        let fake_png = b"\x89PNG\r\n\x1a\nfake-avatar-bytes".to_vec();
        dict.insert("avatar".into(), plist::Value::Data(fake_png.clone()));
        let mut bplist_bytes = Vec::new();
        plist::to_writer_binary(&mut bplist_bytes, &plist::Value::Dictionary(dict)).unwrap();

        let nk = [0x99u8; 16];
        let keys = derive_nickname_keys(&nk).unwrap();
        let iv = [0xAAu8; 12];
        let (ct, tag) = encrypt_nickname_field(&keys, "publicData", &iv, &bplist_bytes).unwrap();

        let mut env = plist::Dictionary::new();
        env.insert("c".into(), plist::Value::Data(ct));
        env.insert("i".into(), plist::Value::Data(iv.to_vec()));
        env.insert("t".into(), plist::Value::Data(tag.to_vec()));
        let mut env_bytes = Vec::new();
        plist::to_writer_binary(&mut env_bytes, &plist::Value::Dictionary(env)).unwrap();

        let decrypted = decrypt_cipher_blob(&nk, "publicData", &env_bytes).unwrap();
        let nick = parse_nickname_bplist(&decrypted).unwrap();
        assert_eq!(nick.first_name.as_deref(), Some("Jane"));
        assert_eq!(nick.last_name.as_deref(), Some("Doe"));
        assert_eq!(nick.avatar_bytes.as_deref(), Some(fake_png.as_slice()));
        assert_eq!(
            detect_avatar_media_type(nick.avatar_bytes.as_deref().unwrap())
                .unwrap()
                .extension,
            "png"
        );
    }

    #[test]
    fn decode_nickname_record_handles_nskeyed_avatar_asset_and_fails_closed_on_wrong_key() {
        use crate::cloudkit_proto::{
            record::{
                field::{Identifier as RecordFieldIdentifier, Value as RecordFieldValue},
                Field as RecordField,
            },
            Asset, Record,
        };

        // 1. NSKeyedArchiver IMNickname with nested IMNicknameAvatarImage + displayName fallback.
        let mut avatar_obj = plist::Dictionary::new();
        let fake_heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heic".to_vec();
        avatar_obj.insert("imageData".into(), plist::Value::Data(fake_heic.clone()));

        let mut root_obj = plist::Dictionary::new();
        root_obj.insert("displayName".into(), plist::Value::String("Ada Lovelace".into()));
        root_obj.insert("avatarImage".into(), plist::Value::Uid(plist::Uid::new(2)));

        let mut top = plist::Dictionary::new();
        top.insert("root".into(), plist::Value::Uid(plist::Uid::new(1)));

        let mut archive = plist::Dictionary::new();
        archive.insert("$archiver".into(), plist::Value::String("NSKeyedArchiver".into()));
        archive.insert("$version".into(), plist::Value::Integer(100_000.into()));
        archive.insert("$top".into(), plist::Value::Dictionary(top));
        archive.insert(
            "$objects".into(),
            plist::Value::Array(vec![
                plist::Value::String("$null".into()),
                plist::Value::Dictionary(root_obj),
                plist::Value::Dictionary(avatar_obj),
            ]),
        );
        let mut archive_bytes = Vec::new();
        plist::to_writer_binary(&mut archive_bytes, &plist::Value::Dictionary(archive)).unwrap();

        let nk = [0x5Au8; 16];
        let keys = derive_nickname_keys(&nk).unwrap();
        let iv = [0x11u8; 12];
        let (ct, tag) = encrypt_nickname_field(&keys, "encryptedData", &iv, &archive_bytes).unwrap();
        let mut env = plist::Dictionary::new();
        env.insert("c".into(), plist::Value::Data(ct));
        env.insert("i".into(), plist::Value::Data(iv.to_vec()));
        env.insert("t".into(), plist::Value::Data(tag.to_vec()));
        let mut env_bytes = Vec::new();
        plist::to_writer_binary(&mut env_bytes, &plist::Value::Dictionary(env)).unwrap();

        let rec = Record {
            record_field: vec![RecordField {
                identifier: Some(RecordFieldIdentifier {
                    name: Some("encryptedData".into()),
                }),
                value: Some(RecordFieldValue {
                    bytes_value: Some(env_bytes),
                    ..Default::default()
                }),
            }],
            ..Default::default()
        };

        let decoded = decode_nickname_record(&rec, &nk).unwrap();
        assert_eq!(decoded.first_name.as_deref(), Some("Ada"));
        assert_eq!(decoded.last_name.as_deref(), Some("Lovelace"));
        assert_eq!(decoded.avatar_bytes.as_deref(), Some(fake_heic.as_slice()));
        assert_eq!(
            detect_avatar_media_type(&fake_heic).unwrap().mime_type,
            "image/heic"
        );

        // Wrong key MUST fail closed instead of returning empty SharedNickname::default().
        let wrong_nk = [0xA5u8; 16];
        assert!(decode_nickname_record(&rec, &wrong_nk).is_err());

        // 2. Separate avatar IV/tag metadata + inline encrypted Asset roundtrips cleanly
        //    and rejects tampered asset bytes instead of returning raw ciphertext.
        let fake_jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF".to_vec();
        let av_iv = [0x22u8; 12];
        let (av_ct, av_tag) = encrypt_nickname_field(&keys, "avatar", &av_iv, &fake_jpeg).unwrap();
        let mut av_meta = plist::Dictionary::new();
        av_meta.insert("i".into(), plist::Value::Data(av_iv.to_vec()));
        av_meta.insert("t".into(), plist::Value::Data(av_tag.to_vec()));
        let mut av_meta_bytes = Vec::new();
        plist::to_writer_binary(&mut av_meta_bytes, &plist::Value::Dictionary(av_meta)).unwrap();

        let asset_rec = Record {
            record_field: vec![
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("avatar".into()),
                    }),
                    value: Some(RecordFieldValue {
                        bytes_value: Some(av_meta_bytes.clone()),
                        ..Default::default()
                    }),
                },
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("avatarAsset".into()),
                    }),
                    value: Some(RecordFieldValue {
                        asset_value: Some(Asset {
                            data: Some(av_ct.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                },
            ],
            ..Default::default()
        };
        let av_decoded = decode_nickname_record(&asset_rec, &nk).unwrap();
        assert_eq!(av_decoded.avatar_bytes.as_deref(), Some(fake_jpeg.as_slice()));

        // Tampered asset ciphertext must fail closed.
        let mut bad_ct = av_ct;
        bad_ct[0] ^= 0xFF;
        let bad_asset_rec = Record {
            record_field: vec![
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("avatar".into()),
                    }),
                    value: Some(RecordFieldValue {
                        bytes_value: Some(av_meta_bytes),
                        ..Default::default()
                    }),
                },
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("avatarAsset".into()),
                    }),
                    value: Some(RecordFieldValue {
                        asset_value: Some(Asset {
                            data: Some(bad_ct),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                },
            ],
            ..Default::default()
        };
        assert!(decode_nickname_record(&bad_asset_rec, &nk).is_err());

        // Malformed bplist fails gracefully without panicking.
        assert!(parse_nickname_bplist(b"not a plist").is_err());

        // Non-image ftyp (MP4 video) must NOT be accepted by looks_like_image,
        // and tampered encryptedData + raw PNG avatarAsset must fail closed.
        let mp4_ftyp = [
            0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p', b'm', b'p', b'4', b'2', 0, 0, 0, 0,
            b'i', b's', b'o', b'm', b'm', b'p', b'4', b'2',
        ];
        assert!(!looks_like_image(&mp4_ftyp));

        let tampered_enc_with_raw_png = Record {
            record_field: vec![
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("encryptedData".into()),
                    }),
                    value: Some(RecordFieldValue {
                        bytes_value: Some(vec![0xAA; 64]),
                        ..Default::default()
                    }),
                },
                RecordField {
                    identifier: Some(RecordFieldIdentifier {
                        name: Some("avatarAsset".into()),
                    }),
                    value: Some(RecordFieldValue {
                        asset_value: Some(Asset {
                            data: Some(vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0]),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                },
            ],
            ..Default::default()
        };
        assert!(
            decode_nickname_record(&tampered_enc_with_raw_png, &nk).is_err(),
            "raw avatar fallback must never mask failed encryptedData auth"
        );
    }
}
