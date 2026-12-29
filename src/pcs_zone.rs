//! Protected Cloud Storage (`ProtectedCloudStorage.framework`) zone and record
//! key wrapping and unwrapping.
//!
//! # Key Chain
//!
//! 1. [`parse_pcs_private_key`] parses an exported 96-byte raw P-256 PCS key
//!    (`pub_x || pub_y || priv_scalar`), 97-byte SEC1 (`0x04 || x || y || d`),
//!    64-byte (`pub_x || priv_scalar`), or DER-encoded PCS key into
//!    `(pub_x, priv_scalar)`.
//! 2. [`unwrap_zone`] unwraps a CloudKit zone's `protectionInfo` DER blob under
//!    the PCS service private key using RFC 6637 OpenPGP ECC (ephemeral P-256
//!    ECDH + SHA-256 KDF with Apple's literal `b"fingerprint"` zero-padded to
//!    20 bytes + RFC 3394 AES-128 Key Wrap + 16-bit additive checksum), then
//!    decrypts the zone's inner keybag (applying Apple's `"MsaeEooevaX fooo 012"`
//!    share-key KDF when the signature version != 5) to obtain
//!    `(zone_master, zone_ec_priv)`.
//! 3. [`unwrap_record`] / [`wrap_record`] unwrap and wrap per-record (or zone
//!    template) symmetric master keys under the zone P-256 keypair.

use crate::error::{IMessageError, Result};
use crate::p256;
use crate::pcs;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// RFC 3394 default initial value (`0xA6A6A6A6A6A6A6A6`).
const AES_KW_IV: [u8; 8] = [0xA6; 8];

/// NIST P-256 (secp256r1) OID bytes (`1.2.840.10045.3.1.7`) for RFC 6637 KDF.
const P256_OID: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// RFC 6637 OpenPGP ECDH algorithm ID (18).
const OPENPGP_ALG_ECDH: u8 = 0x12;

/// RFC 6637 KDF parameters: len=3, reserved=1, hash=SHA-256 (8), sym=AES-128 (7).
const RFC6637_KDF_PARAMS: [u8; 4] = [0x03, 0x01, 0x08, 0x07];

/// RFC 6637 anonymous sender marker (20 bytes).
const RFC6637_ANON_SENDER: &[u8; 20] = b"Anonymous Sender    ";

/// Apple PCS RFC 6637 recipient fingerprint: literal `"fingerprint"` zero-padded to 20 bytes.
const APPLE_PCS_FINGERPRINT: [u8; 20] = *b"fingerprint\0\0\0\0\0\0\0\0\0";

/// OpenPGP symmetric algorithm ID for AES-128.
const OPENPGP_SYM_AES128: u8 = 0x07;

/// OpenPGP symmetric algorithm ID for AES-256.
const OPENPGP_SYM_AES256: u8 = 0x09;

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER Reader & Writer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DerItem<'a> {
    tag: u8,
    value: &'a [u8],
}

fn parse_der_tlv(input: &[u8]) -> Result<(DerItem<'_>, &[u8])> {
    if input.len() < 2 {
        return Err(IMessageError::Crypto("DER truncated".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(IMessageError::Crypto("DER invalid length encoding".into()));
        }
        let mut n: usize = 0;
        for &b in &input[2..2 + count] {
            n = (n << 8) | (b as usize);
        }
        (n, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("DER length overflow".into()))?;
    if end > input.len() {
        return Err(IMessageError::Crypto("DER element extends past buffer".into()));
    }
    Ok((
        DerItem {
            tag,
            value: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

fn parse_der_children(mut body: &[u8]) -> Result<Vec<DerItem<'_>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (item, rest) = parse_der_tlv(body)?;
        out.push(item);
        body = rest;
    }
    Ok(out)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &bytes[first_nz..];
    let mut content = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(slice);
    der_tlv(0x02, &content)
}

fn der_parse_u64(val: &[u8]) -> Option<u64> {
    if val.is_empty() || val.len() > 9 {
        return None;
    }
    if val[0] & 0x80 != 0 {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in val {
        acc = acc.checked_shl(8)?.checked_add(b as u64)?;
    }
    Some(acc)
}

// ---------------------------------------------------------------------------
// RFC 3394 AES Key Wrap / Unwrap
// ---------------------------------------------------------------------------

enum AesBlockCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesBlockCipher {
    fn new(kek: &[u8]) -> Result<Self> {
        match kek.len() {
            16 => Ok(Self::Aes128(
                Aes128::new_from_slice(kek)
                    .map_err(|e| IMessageError::Crypto(format!("AES-128-KW key: {e}")))?,
            )),
            32 => Ok(Self::Aes256(
                Aes256::new_from_slice(kek)
                    .map_err(|e| IMessageError::Crypto(format!("AES-256-KW key: {e}")))?,
            )),
            other => Err(IMessageError::Crypto(format!(
                "AES-KW requires 16- or 32-byte KEK, got {other}"
            ))),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(ga),
            Self::Aes256(c) => c.encrypt_block(ga),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.decrypt_block(ga),
            Self::Aes256(c) => c.decrypt_block(ga),
        }
    }
}

/// RFC 3394 AES Key Wrap (AES-128 or AES-256 depending on `kek.len()`).
///
/// `plaintext` must be at least 16 bytes and a multiple of 8 bytes.
pub fn aes_key_wrap(kek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() < 16 || plaintext.len() % 8 != 0 {
        return Err(IMessageError::Crypto(format!(
            "AES-KW plaintext length {} must be >= 16 and a multiple of 8",
            plaintext.len()
        )));
    }
    let cipher = AesBlockCipher::new(kek)?;
    let n = plaintext.len() / 8;
    let mut a = AES_KW_IV;
    let mut r: Vec<[u8; 8]> = plaintext
        .chunks_exact(8)
        .map(|c| {
            let mut blk = [0u8; 8];
            blk.copy_from_slice(c);
            blk
        })
        .collect();

    let mut buf = [0u8; 16];
    for j in 0..6usize {
        for i in 0..n {
            buf[..8].copy_from_slice(&a);
            buf[8..].copy_from_slice(&r[i]);
            cipher.encrypt_block(&mut buf);
            let t = ((n * j + (i + 1)) as u64).to_be_bytes();
            for k in 0..8 {
                a[k] = buf[k] ^ t[k];
            }
            r[i].copy_from_slice(&buf[8..]);
        }
    }
    buf.zeroize();

    let mut out = Vec::with_capacity(8 + plaintext.len());
    out.extend_from_slice(&a);
    for blk in &mut r {
        out.extend_from_slice(blk);
        blk.zeroize();
    }
    a.zeroize();
    Ok(out)
}

/// RFC 3394 AES Key Unwrap (AES-128 or AES-256 depending on `kek.len()`).
///
/// Verifies the `0xA6A6A6A6A6A6A6A6` integrity value in constant time and
/// zeroizes intermediate buffers on failure.
pub fn aes_key_unwrap(kek: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < 24 || ciphertext.len() % 8 != 0 {
        return Err(IMessageError::Crypto(format!(
            "AES-KW ciphertext length {} must be >= 24 and a multiple of 8",
            ciphertext.len()
        )));
    }
    let cipher = AesBlockCipher::new(kek)?;
    let n = (ciphertext.len() / 8) - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&ciphertext[..8]);
    let mut r: Vec<[u8; 8]> = ciphertext[8..]
        .chunks_exact(8)
        .map(|c| {
            let mut blk = [0u8; 8];
            blk.copy_from_slice(c);
            blk
        })
        .collect();

    let mut buf = [0u8; 16];
    for j in (0..6usize).rev() {
        for i in (0..n).rev() {
            let t = ((n * j + (i + 1)) as u64).to_be_bytes();
            for k in 0..8 {
                buf[k] = a[k] ^ t[k];
            }
            buf[8..].copy_from_slice(&r[i]);
            cipher.decrypt_block(&mut buf);
            a.copy_from_slice(&buf[..8]);
            r[i].copy_from_slice(&buf[8..]);
        }
    }
    buf.zeroize();

    let mut diff: u8 = 0;
    for k in 0..8 {
        diff |= a[k] ^ AES_KW_IV[k];
    }
    a.zeroize();
    if diff != 0 {
        for blk in &mut r {
            blk.zeroize();
        }
        return Err(IMessageError::Crypto(
            "AES-KW integrity check failed".into(),
        ));
    }

    let mut out = Vec::with_capacity(n * 8);
    for blk in &mut r {
        out.extend_from_slice(blk);
        blk.zeroize();
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// PCS Private Key Parser
// ---------------------------------------------------------------------------

/// Parse a PCS service or zone P-256 private key into `(pub_x (32 B), priv_scalar (32 B))`.
///
/// Accepts:
/// - 96-byte raw `pub_x (32 B) || pub_y (32 B) || priv_scalar (32 B)` (exported macOS PCS key)
/// - 97-byte raw SEC1 `0x04 || pub_x (32 B) || pub_y (32 B) || priv_scalar (32 B)`
/// - 64-byte raw `pub_x (32 B) || priv_scalar (32 B)`
/// - 32-byte raw `priv_scalar (32 B)` (derives `pub_x` on P-256)
/// - ASN.1 DER `SEQUENCE` wrapping any of the above, or SEC1 `ECPrivateKey` / PKCS#8
pub fn parse_pcs_private_key(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if raw.is_empty() {
        return Err(IMessageError::Crypto("empty PCS private key".into()));
    }
    if raw.starts_with(b"bplist00") {
        let all = parse_all_pcs_private_keys(raw);
        if let Some(first) = all.into_iter().next() {
            return Ok(first);
        }
        return Err(IMessageError::Crypto(
            "no P-256 private key material found in PCS bplist".into(),
        ));
    }
    // Try DER parse first for constructed ASN.1 TLVs (0x30 SEQUENCE, 0x62 PCSIdentity, etc.),
    // falling back to raw fixed-size encodings if bytes coincidentally had bit 0x20 set.
    if (raw[0] & 0x20) != 0 {
        if let Ok(pair) = parse_der_pcs_key(raw, 0) {
            return Ok(pair);
        }
    }
    parse_raw_pcs_key_bytes(raw)
}

/// Extract ALL valid P-256 `(pub_x (32 B), priv_scalar (32 B))` private keys
/// embedded in a PCS Keychain `v_Data` blob (handles raw 96/97/64/32B, SEC1
/// `ECPrivateKey`, PKCS#8, Apple `0x62` `PCSIdentity` containing both signing
/// and encryption keys, and `bplist00` wrappers).
pub fn parse_all_pcs_private_keys(raw: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut push_unique = |pair: (Vec<u8>, Vec<u8>)| {
        if pair.1.len() == 32
            && !pair.1.iter().all(|&b| b == 0)
            && !out.iter().any(|(_, d)| d == &pair.1)
        {
            out.push(pair);
        }
    };

    if raw.is_empty() {
        return out;
    }
    if raw.starts_with(b"bplist00") {
        if let Ok(val) = plist::from_bytes::<plist::Value>(raw) {
            collect_plist_pcs_keys(&val, 0, &mut push_unique);
        }
        if let Ok(expanded) = crate::nsarchive::expand_root(raw) {
            collect_plist_pcs_keys(&expanded, 0, &mut push_unique);
        }
        return out;
    }
    if (raw[0] & 0x20) != 0 {
        // Support both single DER container and concatenated top-level DER TLVs.
        let mut cursor = raw;
        let mut parsed_any = false;
        while !cursor.is_empty() {
            let Ok((item, rest)) = parse_der_tlv(cursor) else {
                break;
            };
            if (item.tag & 0x20) == 0 {
                break;
            }
            let consumed = cursor.len() - rest.len();
            collect_der_pcs_keys(&cursor[..consumed], 0, false, &mut push_unique);
            parsed_any = true;
            cursor = rest;
        }
        if !parsed_any {
            collect_der_pcs_keys(raw, 0, false, &mut push_unique);
        }
    }
    if let Ok(pair) = parse_raw_pcs_key_bytes(raw) {
        push_unique(pair);
    }
    out
}

/// Extract only structurally/cryptographically verified P-256 EC private keys
/// (SEC1 `ECPrivateKey`, verified 64/96/97-byte `(pub_x, d)` blobs, or sibling
/// `(pub, scalar)` pairs) — never guessing that an arbitrary 32-byte blob is an
/// EC scalar instead of an AES-256 symmetric key.
pub(crate) fn parse_verified_ec_private_keys(raw: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut push_unique = |pair: (Vec<u8>, Vec<u8>)| {
        if pair.1.len() == 32
            && !pair.1.iter().all(|&b| b == 0)
            && !out.iter().any(|(_, d)| d == &pair.1)
        {
            out.push(pair);
        }
    };

    if raw.is_empty() {
        return out;
    }
    if raw.starts_with(b"bplist00") {
        if let Ok(val) = plist::from_bytes::<plist::Value>(raw) {
            collect_plist_pcs_keys(&val, 0, &mut push_unique);
        }
        if let Ok(expanded) = crate::nsarchive::expand_root(raw) {
            collect_plist_pcs_keys(&expanded, 0, &mut push_unique);
        }
        return out;
    }
    if raw.len() > 32 && (raw[0] & 0x20) != 0 {
        let mut cursor = raw;
        while !cursor.is_empty() {
            let Ok((item, rest)) = parse_der_tlv(cursor) else {
                break;
            };
            if (item.tag & 0x20) == 0 {
                break;
            }
            let consumed = cursor.len() - rest.len();
            collect_der_pcs_keys(&cursor[..consumed], 0, true, &mut push_unique);
            cursor = rest;
        }
    }
    match raw.len() {
        96 => {
            if let Ok((x, d)) = parse_raw_pcs_key_bytes(raw) {
                if p256::public_x_from_scalar(&d) == x {
                    push_unique((x, d));
                }
            }
        }
        97 if raw[0] == 0x04 => {
            let x = &raw[1..33];
            let d = &raw[65..97];
            if p256::public_x_from_scalar(d) == x {
                push_unique((x.to_vec(), d.to_vec()));
            }
        }
        64 => {
            let x = &raw[0..32];
            let d = &raw[32..64];
            if p256::public_x_from_scalar(d) == x {
                push_unique((x.to_vec(), d.to_vec()));
            }
        }
        _ => {}
    }
    out
}

fn collect_plist_pcs_keys<F: FnMut((Vec<u8>, Vec<u8>))>(
    val: &plist::Value,
    depth: usize,
    push: &mut F,
) {
    if depth > 12 {
        return;
    }
    match val {
        plist::Value::Data(bytes) => {
            if bytes.len() > 32 {
                for pair in parse_verified_ec_private_keys(bytes) {
                    push(pair);
                }
            }
        }
        plist::Value::Array(arr) => {
            for v in arr {
                collect_plist_pcs_keys(v, depth + 1, push);
            }
        }
        plist::Value::Dictionary(dict) => {
            for v in dict.values() {
                collect_plist_pcs_keys(v, depth + 1, push);
            }
        }
        _ => {}
    }
}

fn collect_der_pcs_keys<F: FnMut((Vec<u8>, Vec<u8>))>(
    der: &[u8],
    depth: usize,
    strict: bool,
    push: &mut F,
) {
    if depth > 16 {
        return;
    }
    let Ok((top, trailing)) = parse_der_tlv(der) else {
        return;
    };
    if !trailing.is_empty() || (top.tag & 0x20) == 0 {
        return;
    }
    let Ok(children) = parse_der_children(top.value) else {
        return;
    };

    // SEC1 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING (31..=32 B), ... }
    if top.tag == 0x30
        && children.len() >= 2
        && children[0].tag == 0x02
        && der_parse_u64(children[0].value) == Some(1)
        && children[1].tag == 0x04
        && (children[1].value.len() == 32 || children[1].value.len() == 31)
    {
        let mut priv_d = vec![0u8; 32];
        let v = children[1].value;
        priv_d[32 - v.len()..].copy_from_slice(v);
        let pub_x = p256::public_x_from_scalar(&priv_d);
        if pub_x.len() == 32 {
            push((pub_x, priv_d));
        }
    }

    // Direct OCTET STRINGs carrying 96/97/64-byte raw P-256 keys (verify scalar -> pub_x).
    for child in &children {
        if child.tag == 0x04 {
            match child.value.len() {
                96 => {
                    if let Ok((x, d)) = parse_raw_pcs_key_bytes(child.value) {
                        if p256::public_x_from_scalar(&d) == x {
                            push((x, d));
                        }
                    }
                }
                97 if child.value[0] == 0x04 => {
                    let x = &child.value[1..33];
                    let d = &child.value[65..97];
                    if p256::public_x_from_scalar(d) == x {
                        push((x.to_vec(), d.to_vec()));
                    }
                }
                64 => {
                    let x = &child.value[0..32];
                    let d = &child.value[32..64];
                    if p256::public_x_from_scalar(d) == x {
                        push((x.to_vec(), d.to_vec()));
                    }
                }
                _ => {}
            }
        }
    }

    // Recurse into every nested constructed TLV and every OCTET STRING wrapping a constructed TLV or bplist.
    for child in &children {
        if (child.tag & 0x20) != 0 {
            let nested = der_tlv(child.tag, child.value);
            collect_der_pcs_keys(&nested, depth + 1, strict, push);
        } else if child.tag == 0x04 {
            if child.value.starts_with(b"bplist00") {
                for pair in parse_verified_ec_private_keys(child.value) {
                    push(pair);
                }
            } else if child.value.first().is_some_and(|&b| (b & 0x20) != 0) {
                collect_der_pcs_keys(child.value, depth + 1, strict, push);
            }
        }
    }

    // Fallback: pair of 32-byte OCTET STRINGs where one derives the other, or
    // 65B uncompressed pubkey / 66B BIT STRING paired with a 32-byte private scalar.
    let octets32: Vec<&[u8]> = children
        .iter()
        .filter(|c| c.tag == 0x04 && c.value.len() == 32)
        .map(|c| c.value)
        .collect();
    if octets32.len() >= 2 {
        for i in 0..octets32.len() {
            let derived_x = p256::public_x_from_scalar(octets32[i]);
            if derived_x.len() == 32
                && octets32
                    .iter()
                    .enumerate()
                    .any(|(j, other)| j != i && *other == derived_x.as_slice())
            {
                push((derived_x, octets32[i].to_vec()));
            }
        }
    }
    for d in &octets32 {
        let derived_x = p256::public_x_from_scalar(d);
        if derived_x.len() != 32 {
            continue;
        }
        let has_matching_pub = children.iter().any(|c| {
            (c.tag == 0x04 && c.value.len() == 65 && c.value[0] == 0x04 && &c.value[1..33] == derived_x.as_slice())
                || (c.tag == 0x04 && c.value.len() == 64 && &c.value[0..32] == derived_x.as_slice())
                || (c.tag == 0x03
                    && c.value.len() == 66
                    && c.value[0] == 0x00
                    && c.value[1] == 0x04
                    && &c.value[2..34] == derived_x.as_slice())
        });
        if has_matching_pub {
            push((derived_x, (*d).to_vec()));
        }
    }
    // Single-child SEQUENCE { OCTET STRING(32 B scalar) } wrapper (non-strict only).
    if !strict
        && top.tag == 0x30
        && children.len() == 1
        && children[0].tag == 0x04
        && children[0].value.len() == 32
    {
        if let Ok(pair) = parse_raw_pcs_key_bytes(children[0].value) {
            push(pair);
        }
    }
}

fn parse_raw_pcs_key_bytes(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    match raw.len() {
        96 => {
            let x = &raw[0..32];
            let y = &raw[32..64];
            let d = &raw[64..96];
            if p256::is_on_curve(x, y) {
                return Ok((x.to_vec(), d.to_vec()));
            }
            // Fallback for 96-byte buffers laid out as pub_x || priv_scalar || trailing_meta.
            if p256::public_x_from_scalar(y) == x {
                return Ok((x.to_vec(), y.to_vec()));
            }
            Ok((x.to_vec(), d.to_vec()))
        }
        97 if raw[0] == 0x04 => Ok((raw[1..33].to_vec(), raw[65..97].to_vec())),
        64 => Ok((raw[0..32].to_vec(), raw[32..64].to_vec())),
        32 => {
            let pub_x = p256::public_x_from_scalar(raw);
            if pub_x.len() != 32 {
                return Err(IMessageError::Crypto(
                    "invalid 32-byte P-256 private scalar".into(),
                ));
            }
            Ok((pub_x, raw.to_vec()))
        }
        other => Err(IMessageError::Crypto(format!(
            "unrecognized PCS private key format ({other} bytes)"
        ))),
    }
}

fn parse_der_pcs_key(der: &[u8], depth: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    if depth > 12 {
        return Err(IMessageError::Crypto("PCS key DER nesting too deep".into()));
    }
    let (top, trailing) = parse_der_tlv(der)?;
    if !trailing.is_empty() || (top.tag & 0x20) == 0 {
        return Err(IMessageError::Crypto(
            "PCS key DER root is not a constructed TLV".into(),
        ));
    }
    let children = parse_der_children(top.value)?;

    // Check SEC1 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING (32 B), ... }
    if top.tag == 0x30
        && children.len() >= 2
        && children[0].tag == 0x02
        && der_parse_u64(children[0].value) == Some(1)
        && children[1].tag == 0x04
        && (children[1].value.len() == 32 || children[1].value.len() == 31)
    {
        let mut priv_d = vec![0u8; 32];
        let v = children[1].value;
        priv_d[32 - v.len()..].copy_from_slice(v);
        let mut pub_x: Option<Vec<u8>> = None;
        for child in &children[2..] {
            // [1] EXPLICIT BIT STRING (0x00 || 0x04 || x || y)
            if child.tag == 0xa1 {
                if let Ok((bit_str, _)) = parse_der_tlv(child.value) {
                    if bit_str.tag == 0x03
                        && bit_str.value.len() == 66
                        && bit_str.value[0] == 0x00
                        && bit_str.value[1] == 0x04
                    {
                        pub_x = Some(bit_str.value[2..34].to_vec());
                    }
                }
            }
        }
        let pub_x = pub_x.unwrap_or_else(|| p256::public_x_from_scalar(&priv_d));
        return Ok((pub_x, priv_d));
    }

    // Check direct OCTET STRING carrying raw key bytes (64, 96, or 97 bytes)
    for child in &children {
        if child.tag == 0x04 {
            match child.value.len() {
                96 => return parse_raw_pcs_key_bytes(child.value),
                97 if child.value[0] == 0x04 => return parse_raw_pcs_key_bytes(child.value),
                64 => {
                    let x = &child.value[0..32];
                    let d = &child.value[32..64];
                    if p256::public_x_from_scalar(d) == x {
                        return Ok((x.to_vec(), d.to_vec()));
                    }
                }
                _ => {}
            }
        }
    }

    // Recurse into any nested constructed TLV (SEQUENCE, SET, context [n], APPLICATION [n])
    // or OCTET STRING wrapping a constructed TLV (e.g. PKCS#8 / PCSKeyBag / 0x62 PCSIdentity).
    for child in &children {
        if (child.tag & 0x20) != 0 {
            let nested = der_tlv(child.tag, child.value);
            if let Ok(pair) = parse_der_pcs_key(&nested, depth + 1) {
                return Ok(pair);
            }
        } else if child.tag == 0x04
            && child.value.first().is_some_and(|&b| (b & 0x20) != 0)
        {
            if let Ok(pair) = parse_der_pcs_key(child.value, depth + 1) {
                return Ok(pair);
            }
        }
    }

    // Fallback: two 32-byte OCTET STRINGs (pub_x, priv_scalar) or a single 32-byte scalar
    let octets32: Vec<&[u8]> = children
        .iter()
        .filter(|c| c.tag == 0x04 && c.value.len() == 32)
        .map(|c| c.value)
        .collect();
    if octets32.len() >= 2 {
        return Ok((octets32[0].to_vec(), octets32[1].to_vec()));
    }
    if octets32.len() == 1 {
        return parse_raw_pcs_key_bytes(octets32[0]);
    }

    Err(IMessageError::Crypto(
        "no P-256 private key material found in PCS DER".into(),
    ))
}

// ---------------------------------------------------------------------------
// RFC 6637 OpenPGP ECC KDF + Key Wrap/Unwrap
// ---------------------------------------------------------------------------

/// RFC 6637 Section 7 SHA-256 KDF as used by Apple `ProtectedCloudStorage.framework`.
///
/// Computes `SHA256(0x00000001 || shared_x || Param)[0..16]`, where `Param` ends
/// with Apple's literal `b"fingerprint"` zero-padded to 20 bytes.
pub fn rfc6637_kdf(shared_x: &[u8]) -> Result<[u8; 16]> {
    if shared_x.len() != 32 {
        return Err(IMessageError::Crypto(format!(
            "RFC 6637 ECDH shared_x must be 32 bytes, got {}",
            shared_x.len()
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update([0x00, 0x00, 0x00, 0x01]);
    hasher.update(shared_x);
    hasher.update([P256_OID.len() as u8]);
    hasher.update(P256_OID);
    hasher.update([OPENPGP_ALG_ECDH]);
    hasher.update(RFC6637_KDF_PARAMS);
    hasher.update(RFC6637_ANON_SENDER);
    hasher.update(APPLE_PCS_FINGERPRINT);
    let mut digest = hasher.finalize();
    let mut kek = [0u8; 16];
    kek.copy_from_slice(&digest[..16]);
    digest.zeroize();
    Ok(kek)
}

fn rfc6637_checksum(key: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for &b in key {
        sum = (sum + b as u32) & 0xffff;
    }
    sum as u16
}

fn decode_p256_point(pub_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    match pub_bytes.len() {
        65 if pub_bytes[0] == 0x04 => {
            let x = pub_bytes[1..33].to_vec();
            let y = pub_bytes[33..65].to_vec();
            if !p256::is_on_curve(&x, &y) {
                return Err(IMessageError::Crypto(
                    "uncompressed P-256 point is not on curve".into(),
                ));
            }
            Ok((x, y))
        }
        64 => {
            let x = pub_bytes[0..32].to_vec();
            let y = pub_bytes[32..64].to_vec();
            if !p256::is_on_curve(&x, &y) {
                return Err(IMessageError::Crypto(
                    "raw P-256 point is not on curve".into(),
                ));
            }
            Ok((x, y))
        }
        33 if pub_bytes[0] == 0x02 || pub_bytes[0] == 0x03 => {
            let want_odd = pub_bytes[0] == 0x03;
            let (p1, p2) = p256::point_from_x(&pub_bytes[1..33])?;
            let p1_odd = (p1.1[31] & 1) == 1;
            Ok(if p1_odd == want_odd { p1 } else { p2 })
        }
        1..=32 => {
            // Compact x-only P-256 coordinate (possibly stripped of leading zero bytes by MPI).
            // For ECDH, (k * (x, -y)).x == (k * (x, y)).x so either y parity yields
            // the identical shared x-coordinate.
            let mut x32 = [0u8; 32];
            x32[32 - pub_bytes.len()..].copy_from_slice(pub_bytes);
            let (p1, _p2) = p256::point_from_x(&x32)?;
            Ok(p1)
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported P-256 public key length {other}"
        ))),
    }
}

fn random_p256_scalar() -> Zeroizing<[u8; 32]> {
    let n = p256::order();
    let one = BigUint::from(1u32);
    loop {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let k = BigUint::from_bytes_be(&raw);
        if k >= one && k < n {
            return Zeroizing::new(raw);
        }
    }
}

/// Wrap a symmetric session key (16 or 32 bytes) to a P-256 recipient public key
/// using Apple PCS's RFC 6637 OpenPGP ECC construction.
///
/// Returns `(ephemeral_pub_65b, wrapped_key)`.
pub fn rfc6637_wrap(session_key: &[u8], recipient_pub: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let sym_alg = match session_key.len() {
        16 => OPENPGP_SYM_AES128,
        32 => OPENPGP_SYM_AES256,
        other => {
            return Err(IMessageError::Crypto(format!(
                "RFC 6637 session key must be 16 or 32 bytes, got {other}"
            )))
        }
    };
    let peer_pt = decode_p256_point(recipient_pub)?;
    let eph_priv = random_p256_scalar();
    let eph_pub = p256::public_from_scalar(&eph_priv[..]);
    if eph_pub.len() != 65 {
        return Err(IMessageError::Crypto(
            "failed to derive ephemeral P-256 public key".into(),
        ));
    }

    let shared_x = Zeroizing::new(p256::ecdh_xy(&eph_priv[..], &peer_pt)?);
    let mut kek = Zeroizing::new(rfc6637_kdf(&shared_x)?);

    // RFC 6637 §8 frame: [sym_alg(1)] || key || checksum(2) || pkcs5_pad
    let checksum = rfc6637_checksum(session_key);
    let raw_len = 1 + session_key.len() + 2;
    let pad_len = 8 - (raw_len % 8);
    let mut frame = Zeroizing::new(Vec::with_capacity(raw_len + pad_len));
    frame.push(sym_alg);
    frame.extend_from_slice(session_key);
    frame.extend_from_slice(&checksum.to_be_bytes());
    frame.resize(raw_len + pad_len, pad_len as u8);

    let wrapped = aes_key_wrap(&kek[..], &frame)?;
    kek.zeroize();
    Ok((eph_pub, wrapped))
}

/// Unwrap an RFC 6637 OpenPGP ECC wrapped session key using `recipient_priv` (32-byte scalar).
pub fn rfc6637_unwrap(
    eph_pub: &[u8],
    wrapped_key: &[u8],
    recipient_priv: &[u8],
) -> Result<Vec<u8>> {
    if recipient_priv.len() != 32 {
        return Err(IMessageError::Crypto(format!(
            "P-256 private scalar must be 32 bytes, got {}",
            recipient_priv.len()
        )));
    }
    let eph_pt = decode_p256_point(eph_pub)?;
    let shared_x = Zeroizing::new(p256::ecdh_xy(recipient_priv, &eph_pt)?);
    let kek = Zeroizing::new(rfc6637_kdf(&shared_x)?);
    let frame = Zeroizing::new(aes_key_unwrap(&kek[..], wrapped_key)?);

    if frame.len() < 8 {
        return Err(IMessageError::Crypto(
            "RFC 6637 unwrapped frame too short".into(),
        ));
    }
    let pad_len = *frame.last().unwrap() as usize;
    if pad_len == 0 || pad_len > frame.len() {
        return Err(IMessageError::Crypto(
            "RFC 6637 invalid PKCS#5 padding length".into(),
        ));
    }
    // Constant-time padding byte check
    let mut pad_bad: u8 = 0;
    for &b in &frame[frame.len() - pad_len..] {
        pad_bad |= b ^ (pad_len as u8);
    }
    if pad_bad != 0 {
        return Err(IMessageError::Crypto(
            "RFC 6637 invalid PKCS#5 padding bytes".into(),
        ));
    }
    let body = &frame[..frame.len() - pad_len];
    if body.len() < 1 + 16 + 2 {
        return Err(IMessageError::Crypto(
            "RFC 6637 unwrapped body too short".into(),
        ));
    }
    let sym_alg = body[0];
    let key = &body[1..body.len() - 2];
    let expected_len = match sym_alg {
        0x01 if key.len() == 16 || key.len() == 32 => key.len(),
        OPENPGP_SYM_AES128 => 16,
        OPENPGP_SYM_AES256 => 32,
        other => {
            return Err(IMessageError::Crypto(format!(
                "RFC 6637 unsupported symmetric alg 0x{other:02x}"
            )))
        }
    };
    if key.len() != expected_len {
        return Err(IMessageError::Crypto(format!(
            "RFC 6637 key length {} does not match alg 0x{sym_alg:02x} (expected {expected_len})",
            key.len()
        )));
    }
    let stored_csum = u16::from_be_bytes([body[body.len() - 2], body[body.len() - 1]]);
    let actual_csum = rfc6637_checksum(key);
    if stored_csum != actual_csum {
        return Err(IMessageError::Crypto(
            "RFC 6637 16-bit additive checksum mismatch".into(),
        ));
    }
    Ok(key.to_vec())
}

// ---------------------------------------------------------------------------
// Record & Zone ProtectionInfo DER Encoding / Decoding
// ---------------------------------------------------------------------------

/// Parse an RFC 6637 encrypted session key blob into `(eph_pub, wrapped_key)`.
///
/// Supports:
/// - OpenPGP MPI framing: `[0x02, 0x03, 0x04, x(32), y(32), wrapped_len(1), wrapped(..)]`
/// - Uncompressed SEC1 + length: `[0x04, x(32), y(32), wrapped_len(1), wrapped(..)]`
/// - Uncompressed SEC1 + raw AES-KW: `[0x04, x(32), y(32), wrapped(24..48)]`
fn parse_rfc6637_blob(blob: &[u8]) -> Option<(&[u8], &[u8])> {
    // OpenPGP MPI uncompressed: bitlen 0x0203 (515 bits) + 65-byte 0x04||x||y + 1-byte wrapped_len + wrapped
    if blob.len() >= 2 + 65 + 1 + 24 && blob[0] == 0x02 && blob[1] == 0x03 && blob[2] == 0x04 {
        let eph_pub = &blob[2..67];
        let wlen = blob[67] as usize;
        if wlen >= 24 && wlen % 8 == 0 && 68 + wlen <= blob.len() {
            return Some((eph_pub, &blob[68..68 + wlen]));
        }
        let rest = &blob[67..];
        if rest.len() >= 24 && rest.len() % 8 == 0 {
            return Some((eph_pub, rest));
        }
    }
    // Apple CoreCrypto compact-point OpenPGP MPI (`_ccec_rfc6637_wrap_key`):
    // u16be(bitlen <= 256) + ceil(bitlen/8) x-only bytes (<= 32) + 1-byte wrapped_len + wrapped (24..48 B)
    if blob.len() >= 2 + 1 + 1 + 24 {
        let bitlen = u16::from_be_bytes([blob[0], blob[1]]) as usize;
        if (1..=256).contains(&bitlen) {
            let xlen = bitlen.div_ceil(8);
            if blob.len() >= 2 + xlen + 1 + 24 {
                let eph_pub = &blob[2..2 + xlen];
                let wlen = blob[2 + xlen] as usize;
                if wlen >= 24 && wlen % 8 == 0 && 2 + xlen + 1 + wlen == blob.len() {
                    return Some((eph_pub, &blob[2 + xlen + 1..]));
                }
            }
        }
    }
    // Raw 65-byte SEC1 + 1-byte length + wrapped
    if blob.len() >= 65 + 1 + 24 && blob[0] == 0x04 {
        let eph_pub = &blob[..65];
        let wlen = blob[65] as usize;
        if wlen >= 24 && wlen % 8 == 0 && 66 + wlen == blob.len() {
            return Some((eph_pub, &blob[66..66 + wlen]));
        }
        let rest = &blob[65..];
        if rest.len() >= 24 && rest.len() % 8 == 0 {
            return Some((eph_pub, rest));
        }
    }
    None
}

fn encode_rfc6637_blob(eph_pub: &[u8], wrapped_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + eph_pub.len() + 1 + wrapped_key.len());
    out.extend_from_slice(&[0x02, 0x03]); // 515-bit OpenPGP MPI header for 0x04||x||y
    out.extend_from_slice(eph_pub);
    out.push(wrapped_key.len() as u8);
    out.extend_from_slice(wrapped_key);
    out
}

/// Collect candidate `(eph_pub, wrapped_key)` pairs from a PCS DER tree.
fn collect_rfc6637_candidates<'a>(der: &'a [u8], depth: usize, out: &mut Vec<(&'a [u8], &'a [u8])>) {
    if depth > 8 || der.is_empty() {
        return;
    }
    let Ok((item, _)) = parse_der_tlv(der) else {
        return;
    };
    if item.tag == 0x04 {
        if let Some(pair) = parse_rfc6637_blob(item.value) {
            out.push(pair);
        }
        if item.value.first() == Some(&0x30) {
            collect_rfc6637_candidates(item.value, depth + 1, out);
        }
        return;
    }
    if item.tag == 0x30 || item.tag == 0x31 || (item.tag & 0x20 != 0) {
        let Ok(children) = parse_der_children(item.value) else {
            return;
        };
        // Check adjacent separate OCTET STRINGs: (eph_pub 65B/33B/32B, wrapped 24..48B)
        for pair in children.windows(2) {
            if pair[0].tag == 0x04
                && pair[1].tag == 0x04
                && matches!(pair[0].value.len(), 65 | 64 | 33 | 32)
                && pair[1].value.len() >= 24
                && pair[1].value.len() % 8 == 0
                && pair[1].value.len() <= 64
            {
                if pair[0].value.len() != 65 || pair[0].value[0] == 0x04 {
                    out.push((pair[0].value, pair[1].value));
                }
            }
        }
        // Recurse into each child
        let mut cursor = item.value;
        while !cursor.is_empty() {
            let Ok((child, rest)) = parse_der_tlv(cursor) else {
                break;
            };
            let consumed = cursor.len() - rest.len();
            let child_slice = &cursor[..consumed];
            if child.tag == 0x04 {
                if let Some(pair) = parse_rfc6637_blob(child.value) {
                    out.push(pair);
                }
                if child.value.first() == Some(&0x30) {
                    collect_rfc6637_candidates(child.value, depth + 1, out);
                }
            } else if child.tag == 0x30 || child.tag == 0x31 || (child.tag & 0x20 != 0) {
                collect_rfc6637_candidates(child_slice, depth + 1, out);
            }
            cursor = rest;
        }
    }
}

/// Wrap a CloudKit record master key (`record_key`, 16 or 32 bytes) under a zone
/// P-256 public key (`zone_ec_pub`, 32-byte x-only or 65-byte uncompressed SEC1)
/// into a PCS DER `ProtectionInfo` blob.
pub fn wrap_record(record_key: &[u8], zone_ec_pub: &[u8]) -> Result<Vec<u8>> {
    let (eph_pub, wrapped) = rfc6637_wrap(record_key, zone_ec_pub)?;
    let rfc_blob = encode_rfc6637_blob(&eph_pub, &wrapped);

    // Derive a 20-byte recipient key identifier from the recipient x-coordinate
    let (rx, _) = decode_p256_point(zone_ec_pub)?;
    let recip_id = &Sha256::digest(&rx)[..20];

    let mut entry_body = Vec::new();
    entry_body.extend_from_slice(&der_integer_u64(1));
    entry_body.extend_from_slice(&der_tlv(0x04, recip_id));
    entry_body.extend_from_slice(&der_tlv(0x04, &rfc_blob));
    let entry_seq = der_tlv(0x30, &entry_body);
    let set_of_keys = der_tlv(0x31, &entry_seq);

    let mut outer = Vec::new();
    outer.extend_from_slice(&der_integer_u64(4));
    outer.extend_from_slice(&set_of_keys);
    Ok(der_tlv(0x30, &outer))
}

/// All key material unwrapped from a CloudKit zone's `protectionInfo` DER blob
/// across one or more PCS key rotations.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UnwrappedZone {
    /// All valid zone master keys unwrapped from `zone.protection_info`
    /// (current primary master key first, followed by any additional/prior keys).
    pub master_keys: Vec<Vec<u8>>,
    /// All valid zone P-256 EC private scalars (32 B each) extracted from the
    /// zone's encrypted keybag across key rotations (deduplicated, in order).
    pub ec_priv_keys: Vec<Vec<u8>>,
}

impl std::fmt::Debug for UnwrappedZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrappedZone")
            .field("master_key_count", &self.master_keys.len())
            .field("ec_identity_count", &self.ec_priv_keys.len())
            .finish()
    }
}

impl UnwrappedZone {
    /// Primary zone master key (first unwrapped master key).
    pub fn primary_master_key(&self) -> &[u8] {
        self.master_keys.first().map(Vec::as_slice).unwrap_or(&[])
    }

    /// Primary zone EC P-256 private scalar (first recovered zone identity).
    pub fn primary_ec_priv(&self) -> &[u8] {
        self.ec_priv_keys.first().map(Vec::as_slice).unwrap_or(&[])
    }

    /// Unwrap a record `protectionInfo` DER blob against ANY valid EC identity
    /// in this zone.
    pub fn unwrap_record_key(&self, protection_der: &[u8]) -> Result<Vec<u8>> {
        unwrap_record_with_identities(protection_der, &self.ec_priv_keys)
    }

    /// Unwrap a zone record template (or per-record `protectionInfo`) DER blob
    /// against ANY valid EC identity in this zone, also extracting prior field
    /// keys from the template's authenticated PCS v3 encrypted attributes.
    pub fn unwrap_record_template(&self, template_der: &[u8]) -> Result<UnwrappedRecordTemplate> {
        unwrap_record_template(template_der, &self.ec_priv_keys)
    }

    /// Assemble the ordered, deduplicated pool of candidate PCS field keys for a
    /// record in this zone: per-record keys first, then zone template current and
    /// prior keys, then zone master keys.
    pub fn candidate_field_keys(
        &self,
        per_record_template: Option<&UnwrappedRecordTemplate>,
        zone_template: Option<&UnwrappedRecordTemplate>,
    ) -> Vec<Vec<u8>> {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut push_unique = |k: &[u8]| {
            if !k.is_empty() && !keys.iter().any(|existing| existing.as_slice() == k) {
                keys.push(k.to_vec());
            }
        };
        if let Some(rec_tpl) = per_record_template {
            push_unique(&rec_tpl.master_key);
            for pk in &rec_tpl.prior_keys {
                push_unique(pk);
            }
        }
        if let Some(ztpl) = zone_template {
            push_unique(&ztpl.master_key);
            for pk in &ztpl.prior_keys {
                push_unique(pk);
            }
        }
        for zm in &self.master_keys {
            push_unique(zm);
        }
        keys
    }
}

/// Unwrapped key material from a CloudKit zone `record_protection_info` template
/// or a per-record `protection_info` DER blob.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UnwrappedRecordTemplate {
    /// Primary record/template master key unwrapped via RFC 6637 against one of
    /// the zone's valid EC identities.
    pub master_key: Vec<u8>,
    /// Additional/prior symmetric field keys carried in additional wrapped entries
    /// or authenticated PCS v3 encrypted attributes across PCS key rotations.
    pub prior_keys: Vec<Vec<u8>>,
}

impl std::fmt::Debug for UnwrappedRecordTemplate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrappedRecordTemplate")
            .field("master_key_len", &self.master_key.len())
            .field("prior_key_count", &self.prior_keys.len())
            .finish()
    }
}

impl UnwrappedRecordTemplate {
    /// Return all candidate keys in priority order (`master_key`, then `prior_keys`).
    pub fn all_keys(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(1 + self.prior_keys.len());
        if !self.master_key.is_empty() {
            out.push(self.master_key.clone());
        }
        for k in &self.prior_keys {
            if !k.is_empty() && !out.iter().any(|existing| existing == k) {
                out.push(k.clone());
            }
        }
        out
    }
}

/// Unwrap ALL RFC 6637 wrapped symmetric keys in `protection_der` that match ANY
/// P-256 private scalar in `recipient_privs`.
pub fn unwrap_all_records_with_identities(
    protection_der: &[u8],
    recipient_privs: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>> {
    if protection_der.is_empty() {
        return Err(IMessageError::Crypto(
            "empty record protectionInfo DER".into(),
        ));
    }
    if recipient_privs.is_empty() {
        return Err(IMessageError::Crypto(
            "no recipient EC identities provided for record unwrap".into(),
        ));
    }
    let mut candidates = Vec::new();
    if let Some(pair) = parse_rfc6637_blob(protection_der) {
        candidates.push(pair);
    }
    collect_rfc6637_candidates(protection_der, 0, &mut candidates);
    if candidates.is_empty() {
        return Err(IMessageError::Crypto(
            "no RFC 6637 wrapped key found in record protectionInfo".into(),
        ));
    }

    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut last_err = None;
    for (eph_pub, wrapped) in candidates {
        for priv_scalar in recipient_privs {
            if priv_scalar.len() != 32 {
                continue;
            }
            match rfc6637_unwrap(eph_pub, wrapped, priv_scalar) {
                Ok(key) => {
                    if !keys.iter().any(|existing| existing == &key) {
                        keys.push(key);
                    }
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
    }
    if keys.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            IMessageError::Crypto(
                "no valid zone identity could unwrap record protectionInfo".into(),
            )
        }));
    }
    Ok(keys)
}

/// Unwrap a CloudKit record (or zone template) `protectionInfo` DER blob using
/// any valid 32-byte P-256 private scalar from `zone_ec_privs`.
pub fn unwrap_record_with_identities(
    protection_der: &[u8],
    zone_ec_privs: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut keys = unwrap_all_records_with_identities(protection_der, zone_ec_privs)?;
    Ok(keys.remove(0))
}

/// Unwrap a CloudKit record (or zone template) `protectionInfo` DER blob using
/// the zone's 32-byte P-256 private scalar.
pub fn unwrap_record(protection_der: &[u8], zone_ec_priv: &[u8]) -> Result<Vec<u8>> {
    unwrap_record_with_identities(protection_der, &[zone_ec_priv.to_vec()])
}

fn parse_protection_info_outer(der: &[u8]) -> Result<(Option<u64>, Vec<DerItem<'_>>)> {
    let (mut top, _) = parse_der_tlv(der)?;
    if top.tag == 0x61 {
        let (inner, _) = parse_der_tlv(top.value)?;
        top = inner;
    }
    if top.tag != 0x30 {
        return Err(IMessageError::Crypto(
            "protectionInfo is not a DER SEQUENCE".into(),
        ));
    }
    let children = parse_der_children(top.value)?;
    let sig_version: Option<u64> = children
        .iter()
        .find(|c| c.tag == 0x02)
        .and_then(|c| der_parse_u64(c.value));
    Ok((sig_version, children))
}

/// Unwrap a CloudKit zone `record_protection_info` template (or per-record
/// `protection_info`) across all valid zone identities, and decrypt any
/// authenticated PCS v3 encrypted attributes to recover prior generation field
/// keys.
///
/// Fails closed if no zone identity can unwrap the template master key OR if any
/// authenticated PCS v3 encrypted-attribute payload fails GCM verification.
pub fn unwrap_record_template(
    template_der: &[u8],
    zone_ec_privs: &[Vec<u8>],
) -> Result<UnwrappedRecordTemplate> {
    let mut unwrapped_masters = unwrap_all_records_with_identities(template_der, zone_ec_privs)?;
    let master_key = unwrapped_masters.remove(0);
    let mut prior_keys: Vec<Vec<u8>> = unwrapped_masters;

    let Ok((sig_version, children)) = parse_protection_info_outer(template_der) else {
        // Raw RFC 6637 blob without outer ProtectionInfo SEQUENCE has no attributes.
        return Ok(UnwrappedRecordTemplate {
            master_key,
            prior_keys,
        });
    };

    let mut enc_payloads: Vec<&[u8]> = Vec::new();
    collect_protection_info_pcs_v3_attrs(&children, 0, &mut enc_payloads);

    if !enc_payloads.is_empty() {
        // Build ordered decryption key candidates for the template's encrypted attributes.
        let mut attr_dec_keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let all_masters: Vec<&[u8]> = std::iter::once(master_key.as_slice())
            .chain(prior_keys.iter().map(Vec::as_slice))
            .collect();
        for mk in all_masters {
            let sk = pcs::derive_share_key(mk);
            match sig_version {
                Some(5) => {
                    attr_dec_keys.push(Zeroizing::new(mk.to_vec()));
                    attr_dec_keys.push(Zeroizing::new(sk.to_vec()));
                }
                _ => {
                    attr_dec_keys.push(Zeroizing::new(sk.to_vec()));
                    attr_dec_keys.push(Zeroizing::new(mk.to_vec()));
                }
            }
        }

        let mut push_prior = |k: Vec<u8>| {
            if (k.len() == 16 || k.len() == 32)
                && !k.iter().all(|&b| b == 0)
                && k != master_key
                && !prior_keys.iter().any(|existing| existing == &k)
            {
                prior_keys.push(k);
            }
        };

        for payload in enc_payloads {
            let mut decrypted: Option<Zeroizing<Vec<u8>>> = None;
            let mut last_err: Option<IMessageError> = None;
            for dec_key in &attr_dec_keys {
                match pcs::decrypt(dec_key, payload, b"") {
                    Ok(pt) => {
                        decrypted = Some(Zeroizing::new(pt));
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let pt = decrypted.ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    IMessageError::Crypto(
                        "record template authenticated attributes failed PCS v3 decryption".into(),
                    )
                })
            })?;
            for k in extract_symmetric_keys_from_authenticated_attrs(&pt, &[]) {
                push_prior(k);
            }
        }
    }

    Ok(UnwrappedRecordTemplate {
        master_key,
        prior_keys,
    })
}

/// Wrap a record template master key and optional prior generation field keys
/// into a PCS DER `ProtectionInfo` blob under `zone_ec_pub`.
///
/// When `prior_keys` is non-empty, they are encoded into an authenticated PCS v3
/// encrypted-attributes `OCTET STRING` encrypted under `master_key` (`sig_version == 5`)
/// or `pcs::derive_share_key(master_key)` (other versions).
pub fn wrap_record_template(
    master_key: &[u8],
    prior_keys: &[&[u8]],
    zone_ec_pub: &[u8],
    sig_version: u8,
) -> Result<Vec<u8>> {
    let (eph_pub, wrapped) = rfc6637_wrap(master_key, zone_ec_pub)?;
    let rfc_blob = encode_rfc6637_blob(&eph_pub, &wrapped);
    let (rx, _) = decode_p256_point(zone_ec_pub)?;
    let recip_id = &Sha256::digest(&rx)[..20];

    let mut entry_body = Vec::new();
    entry_body.extend_from_slice(&der_integer_u64(1));
    entry_body.extend_from_slice(&der_tlv(0x04, recip_id));
    entry_body.extend_from_slice(&der_tlv(0x04, &rfc_blob));
    let set_of_keys = der_tlv(0x31, &der_tlv(0x30, &entry_body));

    let mut outer = Vec::new();
    outer.extend_from_slice(&der_integer_u64(sig_version as u64));
    outer.extend_from_slice(&set_of_keys);

    if !prior_keys.is_empty() {
        let mut attrs_body = Vec::new();
        for &pk in prior_keys {
            let mut key_entry = Vec::new();
            key_entry.extend_from_slice(&der_tlv(0x04, pk));
            key_entry.extend_from_slice(&der_tlv(0x04, &pcs::key_id(pk)));
            attrs_body.extend_from_slice(&der_tlv(0x30, &key_entry));
        }
        let attrs_der = Zeroizing::new(der_tlv(0x30, &attrs_body));
        let enc_attrs = if sig_version == 5 {
            pcs::encrypt(master_key, &attrs_der, b"")?
        } else {
            let share_key = pcs::derive_share_key(master_key);
            pcs::encrypt(&share_key[..], &attrs_der, b"")?
        };
        outer.extend_from_slice(&der_tlv(0x04, &enc_attrs));
    }

    Ok(der_tlv(0x30, &outer))
}

/// Wrap a zone master key and multiple zone EC private scalars into a PCS zone
/// `protectionInfo` DER blob wrapped to one or more PCS service public keys.
pub fn wrap_zone_multi(
    zone_master: &[u8],
    zone_ec_privs: &[&[u8]],
    service_pubs: &[&[u8]],
    sig_version: u8,
) -> Result<Vec<u8>> {
    if zone_ec_privs.is_empty() {
        return Err(IMessageError::Crypto(
            "zone_ec_privs must contain at least one 32-byte key".into(),
        ));
    }
    if service_pubs.is_empty() {
        return Err(IMessageError::Crypto(
            "service_pubs must contain at least one P-256 public key".into(),
        ));
    }

    let mut inner_entries = Zeroizing::new(Vec::new());
    for &zone_ec_priv in zone_ec_privs {
        if zone_ec_priv.len() != 32 {
            return Err(IMessageError::Crypto(
                "each zone_ec_priv must be 32 bytes".into(),
            ));
        }
        let zone_pub = p256::public_from_scalar(zone_ec_priv);
        if zone_pub.len() != 65 {
            return Err(IMessageError::Crypto(
                "invalid zone P-256 private scalar".into(),
            ));
        }
        let mut key96 = Zeroizing::new(Vec::with_capacity(96));
        key96.extend_from_slice(&zone_pub[1..65]);
        key96.extend_from_slice(zone_ec_priv);
        inner_entries.extend_from_slice(&der_tlv(0x04, &key96));
    }
    let inner_der = Zeroizing::new(der_tlv(0x30, &inner_entries));

    let inner_enc_blob = if sig_version == 5 {
        pcs::encrypt(zone_master, &inner_der, b"")?
    } else {
        let share_key = pcs::derive_share_key(zone_master);
        pcs::encrypt(&share_key[..], &inner_der, b"")?
    };

    let mut set_body = Vec::new();
    for &service_pub in service_pubs {
        let (eph_pub, wrapped) = rfc6637_wrap(zone_master, service_pub)?;
        let rfc_blob = encode_rfc6637_blob(&eph_pub, &wrapped);
        let (sx, _) = decode_p256_point(service_pub)?;
        let recip_id = &Sha256::digest(&sx)[..20];

        let mut entry_body = Vec::new();
        entry_body.extend_from_slice(&der_integer_u64(1));
        entry_body.extend_from_slice(&der_tlv(0x04, recip_id));
        entry_body.extend_from_slice(&der_tlv(0x04, &rfc_blob));
        set_body.extend_from_slice(&der_tlv(0x30, &entry_body));
    }
    let set_of_keys = der_tlv(0x31, &set_body);

    let mut outer = Vec::new();
    outer.extend_from_slice(&der_integer_u64(sig_version as u64));
    outer.extend_from_slice(&set_of_keys);
    outer.extend_from_slice(&der_tlv(0x04, &inner_enc_blob));
    Ok(der_tlv(0x30, &outer))
}

/// Wrap a zone master key and zone EC private key into a PCS zone `protectionInfo`
/// DER blob under `service_pub`.
///
/// `sig_version == 5` encrypts the inner zone keybag directly under `zone_master`;
/// any other `sig_version` derives the inner encryption key via
/// [`pcs::derive_share_key`] (`"MsaeEooevaX fooo 012"`).
pub fn wrap_zone(
    zone_master: &[u8],
    zone_ec_priv: &[u8],
    service_pub: &[u8],
    sig_version: u8,
) -> Result<Vec<u8>> {
    wrap_zone_multi(zone_master, &[zone_ec_priv], &[service_pub], sig_version)
}

/// Unwrap ALL valid zone master keys and ALL valid zone P-256 EC private
/// identities from a CloudKit zone's `protectionInfo` DER blob using one or more
/// PCS service 32-byte private scalars.
pub fn unwrap_zone_with_service_keys(
    zone_pi_der: &[u8],
    service_privs: &[Vec<u8>],
) -> Result<UnwrappedZone> {
    if zone_pi_der.is_empty() {
        return Err(IMessageError::Crypto(
            "empty zone protectionInfo DER".into(),
        ));
    }
    // 1. Unwrap ALL zone master keys via RFC 6637 across all candidate service keys.
    let mut master_keys = unwrap_all_records_with_identities(zone_pi_der, service_privs)?;

    // 2. Parse the outer DER container (`0x61` APPLICATION 1 or `0x30` SEQUENCE)
    //    to extract signature version & encrypted zone keybags.
    let (sig_version, children) = parse_protection_info_outer(zone_pi_der)?;

    // Collect candidate encrypted payloads (PCS v3 OCTET STRINGs starting with 0x03).
    let mut enc_payloads: Vec<&[u8]> = Vec::new();
    collect_protection_info_pcs_v3_attrs(&children, 0, &mut enc_payloads);
    if enc_payloads.is_empty() {
        collect_pcs_v3_payloads(&children, 0, &mut enc_payloads);
    }

    // Decrypt EVERY PCS v3 payload we can authenticate and collect ALL valid zone
    // EC identities (never stopping at the first identity!) plus any prior zone
    // master keys embedded in authenticated attributes. Fail closed if any encrypted
    // keybag payload cannot be authenticated under the available zone master keys so
    // rotated key generations are never silently dropped.
    let mut ec_priv_keys: Vec<Vec<u8>> = Vec::new();
    let mut extra_master_keys: Vec<Vec<u8>> = Vec::new();
    let mut undecrypted_payloads: usize = 0;

    for payload in &enc_payloads {
        let mut decrypted_for_payload = false;
        for zm in &master_keys {
            let share_key = Zeroizing::new(pcs::derive_share_key(zm));
            let candidate_keys: [&[u8]; 2] = match sig_version {
                Some(5) => [zm.as_slice(), &share_key[..]],
                _ => [&share_key[..], zm.as_slice()],
            };
            let mut decrypted_pt: Option<Zeroizing<Vec<u8>>> = None;
            for key in candidate_keys {
                if let Ok(pt) = pcs::decrypt(key, payload, b"") {
                    decrypted_pt = Some(Zeroizing::new(pt));
                    break;
                }
            }
            if let Some(pt) = decrypted_pt {
                decrypted_for_payload = true;
                for (_pubx, priv_d) in parse_all_pcs_private_keys(&pt) {
                    if !ec_priv_keys.iter().any(|existing| existing == &priv_d) {
                        ec_priv_keys.push(priv_d);
                    }
                }
                for sym in extract_symmetric_keys_from_authenticated_attrs(&pt, &ec_priv_keys) {
                    if !master_keys.iter().any(|existing| existing == &sym)
                        && !extra_master_keys.iter().any(|existing| existing == &sym)
                    {
                        extra_master_keys.push(sym);
                    }
                }
                break;
            }
        }
        if !decrypted_for_payload {
            undecrypted_payloads += 1;
        }
    }

    if undecrypted_payloads > 0 {
        return Err(IMessageError::Crypto(format!(
            "failed to authenticate {undecrypted_payloads} of {} encrypted zone keybag(s) in zone protectionInfo",
            enc_payloads.len()
        )));
    }

    if ec_priv_keys.is_empty() {
        return Err(IMessageError::Crypto(
            "failed to decrypt zone private key from zone protectionInfo".into(),
        ));
    }

    master_keys.extend(extra_master_keys);
    Ok(UnwrappedZone {
        master_keys,
        ec_priv_keys,
    })
}

/// Unwrap ALL valid zone master keys and ALL valid zone P-256 EC identities from
/// `zone_pi_der` using a single PCS service private scalar.
pub fn unwrap_zone_all(zone_pi_der: &[u8], service_priv: &[u8]) -> Result<UnwrappedZone> {
    unwrap_zone_with_service_keys(zone_pi_der, &[service_priv.to_vec()])
}

/// Unwrap a CloudKit zone's `protectionInfo` DER blob using the PCS service
/// 32-byte private scalar.
///
/// Returns `(zone_master, zone_ec_priv)`.
pub fn unwrap_zone(zone_pi_der: &[u8], service_priv: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let unwrapped = unwrap_zone_all(zone_pi_der, service_priv)?;
    Ok((
        unwrapped.primary_master_key().to_vec(),
        unwrapped.primary_ec_priv().to_vec(),
    ))
}

fn looks_like_pcs_v3_ciphertext(blob: &[u8]) -> bool {
    if blob.len() < 4 + pcs::PCS_V3_IV_LEN + pcs::PCS_V3_TAG_LEN
        || blob[0] != pcs::PCS_V3_VERSION
    {
        return false;
    }
    let id_len = blob[3] as usize;
    if id_len > 20 || blob.len() < 4 + id_len + pcs::PCS_V3_IV_LEN + pcs::PCS_V3_TAG_LEN {
        return false;
    }
    if parse_rfc6637_blob(blob).is_some() {
        return false;
    }
    // Avoid misclassifying a 33-byte compressed P-256 SEC1 public key (`0x03 || x(32)`).
    if blob.len() == 33 && p256::point_from_x(&blob[1..33]).is_ok() {
        return false;
    }
    true
}

/// Collect PCS v3 encrypted attribute payloads from a `ProtectionInfo` outer
/// `SEQUENCE`, skipping the `SET` (`0x31`) that holds RFC 6637 wrapped keys.
fn collect_protection_info_pcs_v3_attrs<'a>(
    items: &[DerItem<'a>],
    depth: usize,
    out: &mut Vec<&'a [u8]>,
) {
    if depth > 6 {
        return;
    }
    for item in items {
        if item.tag == 0x31 && depth == 0 {
            // Skip top-level `wrappedKeys` SET of RFC 6637 recipient entries.
            continue;
        }
        if item.tag == 0x04 && looks_like_pcs_v3_ciphertext(item.value) {
            out.push(item.value);
        } else if (item.tag & 0x20) != 0 {
            if let Ok(sub) = parse_der_children(item.value) {
                collect_protection_info_pcs_v3_attrs(&sub, depth + 1, out);
            }
        }
    }
}

fn collect_pcs_v3_payloads<'a>(items: &[DerItem<'a>], depth: usize, out: &mut Vec<&'a [u8]>) {
    if depth > 6 {
        return;
    }
    for item in items {
        if item.tag == 0x04 && looks_like_pcs_v3_ciphertext(item.value) {
            out.push(item.value);
        } else if item.tag == 0x30 || item.tag == 0x31 || (item.tag & 0x20 != 0) {
            if let Ok(sub) = parse_der_children(item.value) {
                collect_pcs_v3_payloads(&sub, depth + 1, out);
            }
        }
    }
}

fn is_non_key_attr_label(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "uuid" | "etag" | "keyid" | "key_id" | "id" | "hash" | "sha256" | "signature" | "sig" | "iv" | "salt" | "tag"
    )
}

/// Extract 16- or 32-byte symmetric field/master keys from an authenticated
/// (already GCM-verified) PCS v3 attributes payload (DER `SEQUENCE`/`SET`,
/// `bplist00`, or raw 16/32-byte buffer), excluding known EC scalars and
/// public-key coordinates.
fn extract_symmetric_keys_from_authenticated_attrs(
    pt: &[u8],
    excluded_ec_privs: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let mut prioritized: Vec<Vec<u8>> = Vec::new();
    let mut fallback: Vec<Vec<u8>> = Vec::new();

    // Build exclusion set of EC private scalars and their derived public X coords.
    let mut excluded: Vec<Vec<u8>> = Vec::new();
    for d in excluded_ec_privs {
        excluded.push(d.clone());
        let px = p256::public_x_from_scalar(d);
        if px.len() == 32 {
            excluded.push(px);
        }
    }
    for (px, d) in parse_verified_ec_private_keys(pt) {
        if !excluded.iter().any(|e| e == &d) {
            excluded.push(d);
        }
        if !excluded.iter().any(|e| e == &px) {
            excluded.push(px);
        }
    }

    let push_key = |target: &mut Vec<Vec<u8>>, k: &[u8]| {
        if (k.len() == 16 || k.len() == 32)
            && !k.iter().all(|&b| b == 0)
            && !excluded.iter().any(|e| e.as_slice() == k)
            && !target.iter().any(|e| e.as_slice() == k)
        {
            target.push(k.to_vec());
        }
    };

    if pt.len() == 16 || pt.len() == 32 {
        push_key(&mut prioritized, pt);
        return prioritized;
    }

    if pt.starts_with(b"bplist00") {
        if let Ok(val) = plist::from_bytes::<plist::Value>(pt) {
            collect_plist_symmetric_keys(&val, None, 0, &excluded, &mut prioritized, &mut fallback);
        }
        if let Ok(expanded) = crate::nsarchive::expand_root(pt) {
            collect_plist_symmetric_keys(
                &expanded,
                None,
                0,
                &excluded,
                &mut prioritized,
                &mut fallback,
            );
        }
    } else if pt.first().is_some_and(|&b| (b & 0x20) != 0) {
        let mut cursor = pt;
        while !cursor.is_empty() {
            let Ok((item, rest)) = parse_der_tlv(cursor) else {
                break;
            };
            if (item.tag & 0x20) == 0 {
                break;
            }
            let consumed = cursor.len() - rest.len();
            collect_der_symmetric_keys(
                &cursor[..consumed],
                0,
                &excluded,
                &mut prioritized,
                &mut fallback,
            );
            cursor = rest;
        }
    }

    for k in fallback {
        if !prioritized.iter().any(|e| e == &k) {
            prioritized.push(k);
        }
    }
    prioritized
}

fn collect_plist_symmetric_keys(
    val: &plist::Value,
    parent_key: Option<&str>,
    depth: usize,
    excluded: &[Vec<u8>],
    prioritized: &mut Vec<Vec<u8>>,
    fallback: &mut Vec<Vec<u8>>,
) {
    if depth > 10 {
        return;
    }
    let key_hint = parent_key.is_some_and(|k| {
        let l = k.to_ascii_lowercase();
        l.contains("key") || l.contains("master") || l.contains("prior") || l.contains("old")
    });
    match val {
        plist::Value::Data(bytes) => {
            if bytes.len() == 16 || bytes.len() == 32 {
                if parent_key.is_some_and(is_non_key_attr_label) {
                    return;
                }
                if !bytes.iter().all(|&b| b == 0)
                    && !excluded.iter().any(|e| e.as_slice() == bytes.as_slice())
                {
                    let target = if key_hint { prioritized } else { fallback };
                    if !target.iter().any(|e| e.as_slice() == bytes.as_slice()) {
                        target.push(bytes.clone());
                    }
                }
            } else if bytes.starts_with(b"bplist00") {
                if let Ok(inner) = plist::from_bytes::<plist::Value>(bytes) {
                    collect_plist_symmetric_keys(
                        &inner,
                        parent_key,
                        depth + 1,
                        excluded,
                        prioritized,
                        fallback,
                    );
                }
            } else if bytes.first().is_some_and(|&b| (b & 0x20) != 0) {
                collect_der_symmetric_keys(bytes, depth + 1, excluded, prioritized, fallback);
            }
        }
        plist::Value::Array(arr) => {
            for item in arr {
                collect_plist_symmetric_keys(item, parent_key, depth + 1, excluded, prioritized, fallback);
            }
        }
        plist::Value::Dictionary(dict) => {
            for (k, v) in dict {
                if is_non_key_attr_label(k) {
                    continue;
                }
                collect_plist_symmetric_keys(v, Some(k), depth + 1, excluded, prioritized, fallback);
            }
        }
        _ => {}
    }
}

fn collect_der_symmetric_keys(
    der: &[u8],
    depth: usize,
    excluded: &[Vec<u8>],
    prioritized: &mut Vec<Vec<u8>>,
    fallback: &mut Vec<Vec<u8>>,
) {
    if depth > 12 {
        return;
    }
    let Ok((top, trailing)) = parse_der_tlv(der) else {
        return;
    };
    if !trailing.is_empty() || (top.tag & 0x20) == 0 {
        return;
    }
    let Ok(children) = parse_der_children(top.value) else {
        return;
    };

    // Skip SEC1 ECPrivateKey subtrees (SEQUENCE { INTEGER 1, OCTET STRING(31..=32), ... }).
    if top.tag == 0x30
        && children.len() >= 2
        && children[0].tag == 0x02
        && der_parse_u64(children[0].value) == Some(1)
        && children[1].tag == 0x04
        && (children[1].value.len() == 31 || children[1].value.len() == 32)
    {
        return;
    }

    // Check attribute label + value pair: SEQUENCE { UTF8String/IA5String/PrintableString, ... }
    if top.tag == 0x30
        && children.len() >= 2
        && matches!(children[0].tag, 0x0c | 0x13 | 0x16)
    {
        if let Ok(label) = std::str::from_utf8(children[0].value) {
            if is_non_key_attr_label(label) {
                return;
            }
        }
    }

    // Collect 20-byte key IDs present among sibling OCTET STRINGs to prioritize verified key/key_id pairs.
    let key_ids_20: Vec<&[u8]> = children
        .iter()
        .filter(|c| c.tag == 0x04 && c.value.len() == 20)
        .map(|c| c.value)
        .collect();

    for child in &children {
        if child.tag == 0x04 {
            let v = child.value;
            if (v.len() == 16 || v.len() == 32)
                && !v.iter().all(|&b| b == 0)
                && !excluded.iter().any(|e| e.as_slice() == v)
            {
                let verified_id = !key_ids_20.is_empty() && {
                    let kid = pcs::key_id(v);
                    key_ids_20.iter().any(|&id| id == kid.as_slice())
                };
                let target = if verified_id {
                    &mut *prioritized
                } else {
                    &mut *fallback
                };
                if !target.iter().any(|e| e.as_slice() == v) {
                    target.push(v.to_vec());
                }
            } else if v.starts_with(b"bplist00") {
                if let Ok(val) = plist::from_bytes::<plist::Value>(v) {
                    collect_plist_symmetric_keys(&val, None, depth + 1, excluded, prioritized, fallback);
                }
            } else if v.first().is_some_and(|&b| (b & 0x20) != 0) {
                collect_der_symmetric_keys(v, depth + 1, excluded, prioritized, fallback);
            }
        } else if (child.tag & 0x20) != 0 {
            let nested = der_tlv(child.tag, child.value);
            collect_der_symmetric_keys(&nested, depth + 1, excluded, prioritized, fallback);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3394_nist_aes128_vector() {
        // RFC 3394 Section 4.1: 128-bit KEK + 128-bit key data
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F").unwrap();
        let key_data = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let expected = hex::decode("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5").unwrap();

        let wrapped = aes_key_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected);
        let unwrapped = aes_key_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped, key_data);

        // Single bit flip must fail integrity check
        let mut tampered = wrapped.clone();
        tampered[0] ^= 0x01;
        assert!(aes_key_unwrap(&kek, &tampered).is_err());
    }

    #[test]
    fn parse_pcs_private_key_all_formats() {
        let priv_d = [0x22u8; 32];
        let pub65 = p256::public_from_scalar(&priv_d);
        let pub_x = &pub65[1..33];
        let pub_y = &pub65[33..65];

        // 96-byte raw: x || y || d
        let mut raw96 = Vec::with_capacity(96);
        raw96.extend_from_slice(pub_x);
        raw96.extend_from_slice(pub_y);
        raw96.extend_from_slice(&priv_d);
        assert_eq!(
            parse_pcs_private_key(&raw96).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );

        // 97-byte SEC1: 0x04 || x || y || d
        let mut raw97 = vec![0x04];
        raw97.extend_from_slice(&raw96);
        assert_eq!(
            parse_pcs_private_key(&raw97).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );

        // 64-byte raw: x || d
        let mut raw64 = Vec::with_capacity(64);
        raw64.extend_from_slice(pub_x);
        raw64.extend_from_slice(&priv_d);
        assert_eq!(
            parse_pcs_private_key(&raw64).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );

        // 32-byte raw scalar
        assert_eq!(
            parse_pcs_private_key(&priv_d).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );

        // DER SEQUENCE { OCTET STRING (64 B: x || d) } (matches pcs_sync format)
        let der64 = der_tlv(0x30, &der_tlv(0x04, &raw64));
        assert_eq!(
            parse_pcs_private_key(&der64).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );

        // SEC1 ECPrivateKey DER
        let mut sec1_body = der_integer_u64(1);
        sec1_body.extend_from_slice(&der_tlv(0x04, &priv_d));
        let mut bs = vec![0x00];
        bs.extend_from_slice(&pub65);
        sec1_body.extend_from_slice(&der_tlv(0xa1, &der_tlv(0x03, &bs)));
        let sec1 = der_tlv(0x30, &sec1_body);
        assert_eq!(
            parse_pcs_private_key(&sec1).unwrap(),
            (pub_x.to_vec(), priv_d.to_vec())
        );
    }

    #[test]
    fn rfc6637_wrap_unwrap_16_and_32_byte_keys() {
        let priv_d = [0x31u8; 32];
        let pub65 = p256::public_from_scalar(&priv_d);
        let pub_x = &pub65[1..33];

        for key in [&[0xabu8; 16][..], &[0xcdu8; 32][..]] {
            // Works with full 65-byte pubkey
            let (eph, wrapped) = rfc6637_wrap(key, &pub65).unwrap();
            let recovered = rfc6637_unwrap(&eph, &wrapped, &priv_d).unwrap();
            assert_eq!(recovered, key);

            // Works with 32-byte x-only pubkey
            let (eph2, wrapped2) = rfc6637_wrap(key, pub_x).unwrap();
            let recovered2 = rfc6637_unwrap(&eph2, &wrapped2, &priv_d).unwrap();
            assert_eq!(recovered2, key);

            // Wrong private scalar fails
            assert!(rfc6637_unwrap(&eph, &wrapped, &[0x32u8; 32]).is_err());

            // Tampered wrapped ciphertext fails
            let mut bad = wrapped.clone();
            bad[0] ^= 0xff;
            assert!(rfc6637_unwrap(&eph, &bad, &priv_d).is_err());
        }
    }

    #[test]
    fn wrap_and_unwrap_record_roundtrip() {
        let zone_priv = [0x44u8; 32];
        let zone_pub_x = p256::public_x_from_scalar(&zone_priv);
        let rec_key = [0x99u8; 16];

        let der = wrap_record(&rec_key, &zone_pub_x).unwrap();
        let unwrapped = unwrap_record(&der, &zone_priv).unwrap();
        assert_eq!(unwrapped, rec_key);
        assert!(unwrap_record(&der, &[0x45u8; 32]).is_err());
    }

    #[test]
    fn wrap_and_unwrap_zone_v5_and_share_kdf_versions() {
        let svc_priv = [0x17u8; 32];
        let svc_pub = p256::public_from_scalar(&svc_priv);
        let zone_master = [0x88u8; 16];
        let zone_priv = [0x55u8; 32];

        // Version 5 (direct zone_master encryption of zone keybag)
        let zone_pi_v5 = wrap_zone(&zone_master, &zone_priv, &svc_pub, 5).unwrap();
        let (zm5, zp5) = unwrap_zone(&zone_pi_v5, &svc_priv).unwrap();
        assert_eq!(zm5, zone_master);
        assert_eq!(zp5, zone_priv);

        // Version 4 (uses Apple's "MsaeEooevaX fooo 012" share-key KDF)
        let zone_pi_v4 = wrap_zone(&zone_master, &zone_priv, &svc_pub, 4).unwrap();
        let (zm4, zp4) = unwrap_zone(&zone_pi_v4, &svc_priv).unwrap();
        assert_eq!(zm4, zone_master);
        assert_eq!(zp4, zone_priv);

        // Wrong service key fails
        assert!(unwrap_zone(&zone_pi_v5, &[0x18u8; 32]).is_err());
    }

    #[test]
    fn multi_identity_zone_unwraps_non_first_identity_template_and_prior_field_keys() {
        let svc_priv_1 = [0x11u8; 32];
        let svc_pub_1 = p256::public_from_scalar(&svc_priv_1);
        let svc_priv_2 = [0x12u8; 32];
        let svc_pub_2 = p256::public_from_scalar(&svc_priv_2);

        let zone_master = [0x77u8; 16];
        let zone_id_1 = [0x21u8; 32];
        let zone_id_2 = [0x22u8; 32];
        let zone_id_3 = [0x23u8; 32];
        let zone_pub_2 = p256::public_from_scalar(&zone_id_2);
        let zone_pub_3 = p256::public_from_scalar(&zone_id_3);

        // Zone carries 3 valid EC identities across rotations, wrapped to 2 service keys.
        let zone_pi = wrap_zone_multi(
            &zone_master,
            &[&zone_id_1, &zone_id_2, &zone_id_3],
            &[&svc_pub_1, &svc_pub_2],
            5,
        )
        .unwrap();

        // Unwrapping with the 2nd service key recovers all 3 zone EC identities.
        let unwrapped = unwrap_zone_with_service_keys(
            &zone_pi,
            &[vec![0x99u8; 32], svc_priv_2.to_vec()],
        )
        .unwrap();
        assert_eq!(unwrapped.master_keys, vec![zone_master.to_vec()]);
        assert_eq!(
            unwrapped.ec_priv_keys,
            vec![zone_id_1.to_vec(), zone_id_2.to_vec(), zone_id_3.to_vec()]
        );

        // Record template is encrypted to the 2nd identity (NOT the first!) and
        // stores two prior generation field keys inside authenticated attributes.
        let prior_key_gen0 = [0xA0u8; 16];
        let prior_key_gen1 = [0xA1u8; 32];
        let current_key_gen2 = [0xA2u8; 16];

        for sig_ver in [4u8, 5u8] {
            let tpl_der = wrap_record_template(
                &current_key_gen2,
                &[&prior_key_gen1, &prior_key_gen0],
                &zone_pub_2,
                sig_ver,
            )
            .unwrap();

            // Single first-identity unwrap MUST fail (proving template targets identity #2).
            assert!(unwrap_record(&tpl_der, &zone_id_1).is_err());

            // Multi-identity template unwrap succeeds and recovers current + both prior keys.
            let tpl = unwrapped.unwrap_record_template(&tpl_der).unwrap();
            assert_eq!(tpl.master_key, current_key_gen2);
            assert_eq!(
                tpl.prior_keys,
                vec![prior_key_gen1.to_vec(), prior_key_gen0.to_vec()]
            );

            // Tampering with the authenticated template attributes GCM tag MUST fail closed.
            let mut tampered = tpl_der.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert!(unwrapped.unwrap_record_template(&tampered).is_err());
        }

        // Template carrying bplist00 authenticated attributes also extracts prior keys.
        let mut attr_dict = plist::Dictionary::new();
        attr_dict.insert(
            "oldMasterKeys".into(),
            plist::Value::Array(vec![
                plist::Value::Data(prior_key_gen0.to_vec()),
                plist::Value::Data(prior_key_gen1.to_vec()),
            ]),
        );
        let mut attr_bplist = Vec::new();
        plist::to_writer_binary(&mut attr_bplist, &plist::Value::Dictionary(attr_dict)).unwrap();
        let (eph_pub, wrapped) = rfc6637_wrap(&current_key_gen2, &zone_pub_3).unwrap();
        let rfc_blob = encode_rfc6637_blob(&eph_pub, &wrapped);
        let mut entry = Vec::new();
        entry.extend_from_slice(&der_integer_u64(1));
        entry.extend_from_slice(&der_tlv(0x04, &[0x55u8; 20]));
        entry.extend_from_slice(&der_tlv(0x04, &rfc_blob));
        let enc_bplist = pcs::encrypt(&current_key_gen2, &attr_bplist, b"").unwrap();
        let mut bplist_tpl = Vec::new();
        bplist_tpl.extend_from_slice(&der_integer_u64(5));
        bplist_tpl.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &entry)));
        bplist_tpl.extend_from_slice(&der_tlv(0x04, &enc_bplist));
        let bplist_tpl_der = der_tlv(0x30, &bplist_tpl);

        let tpl_bp = unwrapped.unwrap_record_template(&bplist_tpl_der).unwrap();
        assert_eq!(tpl_bp.master_key, current_key_gen2);
        assert_eq!(
            tpl_bp.prior_keys,
            vec![prior_key_gen0.to_vec(), prior_key_gen1.to_vec()]
        );

        // Unknown identity template fails closed.
        let unknown_pub = p256::public_from_scalar(&[0x66u8; 32]);
        let unknown_tpl = wrap_record(&current_key_gen2, &unknown_pub).unwrap();
        assert!(unwrapped.unwrap_record_template(&unknown_tpl).is_err());

        // Zone containing 2 encrypted keybags where 1 fails authentication MUST fail closed
        // instead of silently dropping the undecryptable rotated generation.
        let mut raw_id1 = Vec::with_capacity(64);
        raw_id1.extend_from_slice(&p256::public_x_from_scalar(&zone_id_1));
        raw_id1.extend_from_slice(&zone_id_1);
        let mut raw_id2 = Vec::with_capacity(64);
        raw_id2.extend_from_slice(&p256::public_x_from_scalar(&zone_id_2));
        raw_id2.extend_from_slice(&zone_id_2);
        let good_keybag = pcs::encrypt(&zone_master, &raw_id1, b"").unwrap();
        let mut bad_keybag = pcs::encrypt(&zone_master, &raw_id2, b"").unwrap();
        let last_b = bad_keybag.len() - 1;
        bad_keybag[last_b] ^= 0x5A;
        let (eph_partial, wrap_partial) = rfc6637_wrap(&zone_master, &svc_pub_1).unwrap();
        let rfc_partial = encode_rfc6637_blob(&eph_partial, &wrap_partial);
        let mut entry_partial = Vec::new();
        entry_partial.extend_from_slice(&der_integer_u64(1));
        entry_partial.extend_from_slice(&der_tlv(0x04, &[0x11u8; 20]));
        entry_partial.extend_from_slice(&der_tlv(0x04, &rfc_partial));
        let mut partial_zone_body = Vec::new();
        partial_zone_body.extend_from_slice(&der_integer_u64(5));
        partial_zone_body.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &entry_partial)));
        partial_zone_body.extend_from_slice(&der_tlv(0x04, &good_keybag));
        partial_zone_body.extend_from_slice(&der_tlv(0x04, &bad_keybag));
        let partial_zone_der = der_tlv(0x30, &partial_zone_body);
        assert!(
            unwrap_zone_with_service_keys(&partial_zone_der, &[svc_priv_1.to_vec()]).is_err(),
            "zone with an undecryptable rotated keybag must fail closed"
        );
    }
}
