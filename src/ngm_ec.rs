//! Classical Apple `MessageProtection` NGM-EC (`E = "pair-ec"`) encryption (`src/ngm_ec.rs`).
//!
//! Implements classical elliptic-curve NGM sealing and opening for devices that
//! support NGM (`pair-ec`) without PQ3/Tetra:
//!
//! 1. Generate a fresh ephemeral P-256 keypair `(eph_sk, eph_pub)` normalized to
//!    Apple's `y <= p - y` compact convention (32-byte X coordinate).
//! 2. Compute `dh = ECDH-P256(eph_sk, peer_prekey_pub)` (32 bytes).
//! 3. Derive `(aes_key_32b, aes_iv_16b)` via `HKDF-SHA256` with salt
//!    `"LastPawn-MessageKeys"`, `IKM = dh`, empty `info`, and `L = 48`
//!    (`key = okm[0..32]`, `iv = okm[32..48]`).
//! 4. Pad the serialized `NGMPBInnerMessage` (`{ message=1, counter=2, kt_gossip_data=3,
//!    debug_info=99 }`) to a 16-byte boundary using protobuf field 15 (`0x7a`) and
//!    encrypt with AES-256-CTR.
//! 5. Sign `dh || peer_prekey_pub || eph_pub || peer_device_pub || ciphertext`
//!    with our long-term P-256 device key (`ECDSA-P256-SHA256`, raw 64-byte `r || s`).
//! 6. Wrap in `NGMPBOuterMessage { encrypted_payload=1, ephemeral_pub=2, signature=3,
//!    key_validator=99 }` where `key_validator` is
//!    `sender_dev[0..2] || recip_dev[0..2] || recip_prekey[0..2] || 0x0c`.
//!
//! On receive, signature verification runs **before** decryption so tampered
//! ciphertexts never reach AES-CTR or protobuf parsing.

use crate::error::{IMessageError, Result};
use crate::messages::p256;
use crate::ngm::NgmIdentity;
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// Wire-protocol HKDF-SHA256 salt for classical NGM-EC (`pair-ec`) key derivation.
pub const NGM_EC_KDF_SALT: &[u8] = b"LastPawn-MessageKeys";

/// Classical NGM protocol version byte placed at the end of `keyValidator` (field 99).
pub const NGM_EC_KEY_VALIDATOR_VERSION: u8 = 0x0c;

/// Build the 7-byte `NGMPBOuterMessage` field 99 (`keyValidator`) tag:
/// `sender_dev[0..2] || recip_dev[0..2] || recip_prekey[0..2] || 0x0c`.
pub fn compute_key_validator(
    sender_device_pub: &[u8; 32],
    recipient_device_pub: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
) -> [u8; 7] {
    [
        sender_device_pub[0],
        sender_device_pub[1],
        recipient_device_pub[0],
        recipient_device_pub[1],
        recipient_prekey_pub[0],
        recipient_prekey_pub[1],
        NGM_EC_KEY_VALIDATOR_VERSION,
    ]
}

/// Plaintext payload carried inside `NGMPBInnerMessage`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NgmInnerMessage {
    /// Inner iMessage payload bytes (usually gzipped bplist, or raw bplist when XML present).
    pub message: Vec<u8>,
    /// Optional per-sender-device monotonic counter (field 2).
    pub counter: u32,
    /// Whether field 2 (`counter`) was explicitly present on the wire.
    pub has_counter: bool,
    /// Optional Key Transparency gossip payload (field 3).
    pub kt_gossip_data: Option<Vec<u8>>,
    /// Optional diagnostic bytes (field 99).
    pub debug_info: Option<Vec<u8>>,
}

impl NgmInnerMessage {
    /// Serialize into `NGMPBInnerMessage` protobuf wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.message.len() + 16);
        write_proto_bytes(&mut out, 1, &self.message);
        if self.has_counter || self.counter > 0 {
            write_proto_varint_field(&mut out, 2, u64::from(self.counter));
        }
        if let Some(gossip) = &self.kt_gossip_data {
            write_proto_bytes(&mut out, 3, gossip);
        }
        if let Some(debug) = &self.debug_info {
            write_proto_bytes(&mut out, 99, debug);
        }
        out
    }

    /// Parse `NGMPBInnerMessage` from protobuf wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut message = None;
        let mut counter = 0u32;
        let mut has_counter = false;
        let mut kt_gossip_data = None;
        let mut debug_info = None;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos, "inner")?;
            let field = tag >> 3;
            let wire = (tag & 7) as u8;
            match (field, wire) {
                (1, 2) => message = Some(read_bytes(data, &mut pos, "inner")?.to_vec()),
                (2, 0) => {
                    let v = read_varint(data, &mut pos, "inner")?;
                    counter = u32::try_from(v)
                        .map_err(|_| IMessageError::Crypto("NGM inner counter overflow".into()))?;
                    has_counter = true;
                }
                (3, 2) => kt_gossip_data = Some(read_bytes(data, &mut pos, "inner")?.to_vec()),
                (99, 2) => debug_info = Some(read_bytes(data, &mut pos, "inner")?.to_vec()),
                _ => skip_wire(data, &mut pos, wire, "inner")?,
            }
        }
        let message = message
            .ok_or_else(|| IMessageError::Crypto("NGMPBInnerMessage missing message".into()))?;
        Ok(Self {
            message,
            counter,
            has_counter,
            kt_gossip_data,
            debug_info,
        })
    }
}

/// Wire container `NGMPBOuterMessage` (`E = "pair-ec"` or `E = "pair-tetra"`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NgmOuterMessage {
    /// Field 1: AES-256-CTR ciphertext of `NGMPBInnerMessage`.
    pub encrypted_payload: Vec<u8>,
    /// Field 2: Sender's 32-byte compact ephemeral P-256 public key.
    pub ephemeral_public_key: Vec<u8>,
    /// Field 3: 64-byte raw `r || s` ECDSA-P256-SHA256 signature.
    pub signature: Vec<u8>,
    /// Field 4: Optional PQ3/Tetra `TetraPB_TetraMessage` payload.
    pub tetra_message: Option<Vec<u8>>,
    /// Field 99: Optional 7-byte `keyValidator` binding sender/recipient keys and version.
    pub key_validator: Option<Vec<u8>>,
}

impl NgmOuterMessage {
    /// Serialize into `NGMPBOuterMessage` protobuf wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.encrypted_payload.len()
                + self.ephemeral_public_key.len()
                + self.signature.len()
                + 24,
        );
        if !self.encrypted_payload.is_empty() {
            write_proto_bytes(&mut out, 1, &self.encrypted_payload);
        }
        if !self.ephemeral_public_key.is_empty() {
            write_proto_bytes(&mut out, 2, &self.ephemeral_public_key);
        }
        if !self.signature.is_empty() {
            write_proto_bytes(&mut out, 3, &self.signature);
        }
        if let Some(tetra) = &self.tetra_message {
            write_proto_bytes(&mut out, 4, tetra);
        }
        if let Some(validator) = &self.key_validator {
            if !validator.is_empty() {
                write_proto_bytes(&mut out, 99, validator);
            }
        }
        out
    }

    /// Decode `NGMPBOuterMessage` from protobuf wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut msg = Self::default();
        while pos < data.len() {
            let tag = read_varint(data, &mut pos, "outer")?;
            let field = tag >> 3;
            let wire = (tag & 7) as u8;
            match (field, wire) {
                (1, 2) => msg.encrypted_payload = read_bytes(data, &mut pos, "outer")?.to_vec(),
                (2, 2) => msg.ephemeral_public_key = read_bytes(data, &mut pos, "outer")?.to_vec(),
                (3, 2) => msg.signature = read_bytes(data, &mut pos, "outer")?.to_vec(),
                (4, 2) => msg.tetra_message = Some(read_bytes(data, &mut pos, "outer")?.to_vec()),
                (99, 2) => msg.key_validator = Some(read_bytes(data, &mut pos, "outer")?.to_vec()),
                _ => skip_wire(data, &mut pos, wire, "outer")?,
            }
        }
        Ok(msg)
    }
}

/// Sliding 64-entry replay-protection window for incoming classical NGM-EC counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecvCounterWindow {
    initialized: bool,
    max_seen: u32,
    bitmap: u64,
}

impl RecvCounterWindow {
    /// Create an empty counter window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `counter` is fresh and mark it seen. Rejects duplicates
    /// and counters that fall behind the 64-entry sliding window.
    pub fn check_and_accept(&mut self, counter: u32) -> Result<()> {
        if !self.initialized {
            self.initialized = true;
            self.max_seen = counter;
            self.bitmap = 1;
            return Ok(());
        }
        if counter > self.max_seen {
            let shift = counter - self.max_seen;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seen = counter;
            Ok(())
        } else {
            let diff = self.max_seen - counter;
            if diff >= 64 {
                return Err(IMessageError::Crypto(format!(
                    "NGM-EC counter {counter} below replay window (max={})",
                    self.max_seen
                )));
            }
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return Err(IMessageError::Crypto(format!(
                    "replayed NGM-EC counter {counter}"
                )));
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

/// Derive `(aes_key_32b, aes_iv_16b)` from the 32-byte P-256 ECDH shared secret
/// using RFC 5869 HKDF-SHA256 with salt `"LastPawn-MessageKeys"` and empty info:
///
/// - `PRK = HMAC-SHA256(key = "LastPawn-MessageKeys", data = dh)`
/// - `T1  = HMAC-SHA256(key = PRK, data = 0x01)` -> `aes_key = T1[0..32]`
/// - `T2  = HMAC-SHA256(key = PRK, data = T1 || 0x02)` -> `aes_iv = T2[0..16]`
pub fn derive_ec_key_and_iv(dh: &[u8; 32]) -> ([u8; 32], [u8; 16]) {
    let mut ext = <HmacSha256 as Mac>::new_from_slice(NGM_EC_KDF_SALT).expect("hmac key");
    ext.update(dh);
    let mut prk: [u8; 32] = ext.finalize().into_bytes().into();

    let mut t1_mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("hmac key");
    t1_mac.update(&[1u8]);
    let mut t1: [u8; 32] = t1_mac.finalize().into_bytes().into();

    let mut t2_mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("hmac key");
    t2_mac.update(&t1);
    t2_mac.update(&[2u8]);
    let mut t2: [u8; 32] = t2_mac.finalize().into_bytes().into();

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&t1);
    iv.copy_from_slice(&t2[..16]);

    prk.zeroize();
    t1.zeroize();
    t2.zeroize();
    (key, iv)
}

/// Build Apple's `NGMMessageSignatureFormatter` signed byte buffer:
/// `dh || recipient_prekey_pub || ephemeral_pub || recipient_device_pub || ciphertext`.
pub fn format_signature_blob(
    dh: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_device_pub: &[u8; 32],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + ciphertext.len());
    out.extend_from_slice(dh);
    out.extend_from_slice(recipient_prekey_pub);
    out.extend_from_slice(ephemeral_pub);
    out.extend_from_slice(recipient_device_pub);
    out.extend_from_slice(ciphertext);
    out
}

/// AES-256-CTR keystream XOR (16-byte big-endian incrementing counter).
fn aes256_ctr_xor(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes256::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(data.len());
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Seal `plaintext` for a peer device using classical NGM-EC (`E = "pair-ec"`),
/// returning serialized `NGMPBOuterMessage` bytes.
pub fn seal_ec(
    our_identity: &NgmIdentity,
    peer_device_pub: &[u8; 32],
    peer_prekey_pub: &[u8; 32],
    plaintext: &[u8],
    counter: u32,
) -> Result<Vec<u8>> {
    seal_ec_with_gossip(
        our_identity,
        peer_device_pub,
        peer_prekey_pub,
        plaintext,
        counter,
        None,
    )
}

/// Seal `plaintext` with optional Key Transparency gossip bytes using classical
/// NGM-EC (`E = "pair-ec"`), returning serialized `NGMPBOuterMessage` bytes.
pub fn seal_ec_with_gossip(
    our_identity: &NgmIdentity,
    peer_device_pub: &[u8; 32],
    peer_prekey_pub: &[u8; 32],
    plaintext: &[u8],
    counter: u32,
    kt_gossip_data: Option<Vec<u8>>,
) -> Result<Vec<u8>> {
    let raw_eph = p256::random_scalar();
    let (mut eph_sk, eph_pub) = NgmIdentity::normalize_scalar(&raw_eph)?;

    let mut dh = p256::ecdh(&eph_sk, peer_prekey_pub)?;
    eph_sk.zeroize();

    let inner = NgmInnerMessage {
        message: plaintext.to_vec(),
        counter,
        has_counter: counter > 0,
        kt_gossip_data,
        debug_info: None,
    };
    let mut inner_bytes = inner.encode();
    let mut padded_inner = crate::tetra::pad_message(&inner_bytes);
    inner_bytes.zeroize();
    let (mut aes_key, mut aes_iv) = derive_ec_key_and_iv(&dh);
    let ct = aes256_ctr_xor(&aes_key, &aes_iv, &padded_inner);
    padded_inner.zeroize();
    aes_key.zeroize();
    aes_iv.zeroize();

    let mut sig_blob = format_signature_blob(&dh, peer_prekey_pub, &eph_pub, peer_device_pub, &ct);
    dh.zeroize();

    let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
    sig_blob.zeroize();
    let sig = p256::ecdsa_sign_raw(our_identity.device_scalar(), &digest)?;

    let validator = compute_key_validator(
        &our_identity.device_public_compact(),
        peer_device_pub,
        peer_prekey_pub,
    );

    let outer = NgmOuterMessage {
        encrypted_payload: ct,
        ephemeral_public_key: eph_pub.to_vec(),
        signature: sig.to_vec(),
        tetra_message: None,
        key_validator: Some(validator.to_vec()),
    };
    Ok(outer.encode())
}

/// Produce a secret-free diagnostic note comparing an incoming `keyValidator`
/// (field 99) against the locally expected key prefixes.
fn describe_key_validator_mismatch(
    received: Option<&[u8]>,
    expected: &[u8; 7],
) -> Option<String> {
    let v = received?;
    if v.len() < 7 {
        return Some(format!("keyValidator len={} (expected 7)", v.len()));
    }
    let mut parts = Vec::new();
    if v[0..2] != expected[0..2] {
        parts.push("sender_device_key");
    }
    if v[2..4] != expected[2..4] {
        parts.push("recipient_device_key");
    }
    if v[4..6] != expected[4..6] {
        parts.push("recipient_prekey");
    }
    if v[6] != expected[6] {
        parts.push("version");
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("keyValidator mismatch on {}", parts.join(",")))
    }
}

/// Verify and decrypt an incoming classical NGM-EC (`E = "pair-ec"`)
/// `NGMPBOuterMessage` blob.
///
/// The ECDSA-P256-SHA256 signature over
/// `dh || our_prekey_pub || eph_pub || our_device_pub || ct` is verified
/// against `sender_device_pub` before decryption runs.
pub fn open_ec(
    our_identity: &NgmIdentity,
    sender_device_pub: &[u8; 32],
    outer_bytes: &[u8],
) -> Result<NgmInnerMessage> {
    let outer = NgmOuterMessage::decode(outer_bytes)?;
    let eph_pub: [u8; 32] = outer
        .ephemeral_public_key
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM-EC ephemeral key must be 32 bytes".into()))?;
    let sig: [u8; 64] = outer
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM-EC signature must be 64 bytes".into()))?;

    let mut dh = p256::ecdh(our_identity.prekey_scalar(), &eph_pub)?;
    let our_prekey = our_identity.prekey_public_compact();
    let our_device = our_identity.device_public_compact();

    let mut sig_blob = format_signature_blob(
        &dh,
        &our_prekey,
        &eph_pub,
        &our_device,
        &outer.encrypted_payload,
    );
    let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
    sig_blob.zeroize();

    let valid = p256::ecdsa_verify_raw(sender_device_pub, &digest, &sig)?;
    if !valid {
        dh.zeroize();
        let expected_validator = compute_key_validator(sender_device_pub, &our_device, &our_prekey);
        let detail = describe_key_validator_mismatch(
            outer.key_validator.as_deref(),
            &expected_validator,
        );
        return Err(IMessageError::Crypto(match detail {
            Some(d) => format!("NGM-EC signature verification failed ({d})"),
            None => "NGM-EC signature verification failed".into(),
        }));
    }

    let (mut aes_key, mut aes_iv) = derive_ec_key_and_iv(&dh);
    dh.zeroize();
    let mut pt = aes256_ctr_xor(&aes_key, &aes_iv, &outer.encrypted_payload);
    aes_key.zeroize();
    aes_iv.zeroize();

    let inner = NgmInnerMessage::decode(&pt);
    pt.zeroize();
    inner
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return;
        }
    }
}

fn write_proto_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    write_varint(out, u64::from(field << 3));
    write_varint(out, value);
}

fn write_proto_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_varint(out, u64::from((field << 3) | 2));
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn read_varint(data: &[u8], pos: &mut usize, ctx: &str) -> Result<u64> {
    let mut out = 0u64;
    for i in 0..10 {
        let b = *data.get(*pos).ok_or_else(|| {
            IMessageError::Crypto(format!("NGM-EC {ctx} protobuf truncated varint"))
        })?;
        *pos += 1;
        if i == 9 && b > 1 {
            return Err(IMessageError::Crypto(format!(
                "NGM-EC {ctx} protobuf varint overflow"
            )));
        }
        out |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err(IMessageError::Crypto(format!(
        "NGM-EC {ctx} protobuf varint overflow"
    )))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize, ctx: &str) -> Result<&'a [u8]> {
    let len = usize::try_from(read_varint(data, pos, ctx)?)
        .map_err(|_| IMessageError::Crypto(format!("NGM-EC {ctx} protobuf length overflow")))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto(format!("NGM-EC {ctx} protobuf length overflow")))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| IMessageError::Crypto(format!("NGM-EC {ctx} protobuf truncated bytes")))?;
    *pos = end;
    Ok(slice)
}

fn skip_wire(data: &[u8], pos: &mut usize, wire: u8, ctx: &str) -> Result<()> {
    match wire {
        0 => {
            read_varint(data, pos, ctx)?;
        }
        1 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| IMessageError::Crypto(format!("NGM-EC {ctx} truncated fixed64")))?;
            *pos = end;
        }
        2 => {
            read_bytes(data, pos, ctx)?;
        }
        5 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| IMessageError::Crypto(format!("NGM-EC {ctx} truncated fixed32")))?;
            *pos = end;
        }
        _ => {
            return Err(IMessageError::Crypto(format!(
                "NGM-EC {ctx} unsupported wire type {wire}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent RFC 5869 HKDF-SHA256 reference for `"LastPawn-MessageKeys"` salt, empty info.
    fn ref_lastpawn_hkdf(dh: &[u8; 32]) -> ([u8; 32], [u8; 16]) {
        let mut ext = <HmacSha256 as Mac>::new_from_slice(b"LastPawn-MessageKeys").unwrap();
        ext.update(dh);
        let prk = ext.finalize().into_bytes();

        let mut m1 = <HmacSha256 as Mac>::new_from_slice(&prk).unwrap();
        m1.update(&[0x01]);
        let t1 = m1.finalize().into_bytes();

        let mut m2 = <HmacSha256 as Mac>::new_from_slice(&prk).unwrap();
        m2.update(&t1);
        m2.update(&[0x02]);
        let t2 = m2.finalize().into_bytes();

        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        key.copy_from_slice(&t1);
        iv.copy_from_slice(&t2[..16]);
        (key, iv)
    }

    #[test]
    fn kdf_matches_lastpawn_messagekeys_hkdf_sha256_vector() {
        let dh = [0x42u8; 32];
        let (key, iv) = derive_ec_key_and_iv(&dh);
        let (ref_key, ref_iv) = ref_lastpawn_hkdf(&dh);
        assert_eq!(key, ref_key);
        assert_eq!(iv, ref_iv);

        // Changing a single bit of DH changes both key and IV.
        let mut dh2 = dh;
        dh2[31] ^= 1;
        let (key2, iv2) = derive_ec_key_and_iv(&dh2);
        assert_ne!(key, key2);
        assert_ne!(iv, iv2);
    }

    #[test]
    fn ngm_ec_seal_open_roundtrip_key_validator_and_tamper_rejection() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let mallory = NgmIdentity::generate().unwrap();

        let sealed = seal_ec_with_gossip(
            &alice,
            &bob.device_public_compact(),
            &bob.prekey_public_compact(),
            b"classical ngm-ec payload",
            42,
            Some(b"kt-gossip".to_vec()),
        )
        .unwrap();

        // Outer message carries exact 7-byte keyValidator in field 99 and 16-byte aligned ciphertext.
        let outer = NgmOuterMessage::decode(&sealed).unwrap();
        assert_eq!(outer.ephemeral_public_key.len(), 32);
        assert_eq!(outer.signature.len(), 64);
        assert_eq!(outer.encrypted_payload.len() % 16, 0);
        let expected_validator = compute_key_validator(
            &alice.device_public_compact(),
            &bob.device_public_compact(),
            &bob.prekey_public_compact(),
        );
        assert_eq!(outer.key_validator.as_deref(), Some(&expected_validator[..]));
        // Verify field 99 wire tag bytes: (99 << 3) | 2 = 794 -> varint [0x9a, 0x06], len 7.
        let mut expected_f99 = vec![0x9a, 0x06, 0x07];
        expected_f99.extend_from_slice(&expected_validator);
        assert!(
            sealed.windows(expected_f99.len()).any(|w| w == expected_f99),
            "NGMPBOuterMessage must encode field 99 keyValidator with tag 0x9a 0x06"
        );

        let opened = open_ec(&bob, &alice.device_public_compact(), &sealed).unwrap();
        assert_eq!(opened.message, b"classical ngm-ec payload");
        assert_eq!(opened.counter, 42);
        assert!(opened.has_counter);
        assert_eq!(opened.kt_gossip_data.as_deref(), Some(&b"kt-gossip"[..]));

        // Wrong sender device public key fails signature verification with validator hint.
        let err = open_ec(&bob, &mallory.device_public_compact(), &sealed).unwrap_err();
        let err_s = err.to_string();
        assert!(err_s.contains("signature verification failed"), "{err_s}");
        assert!(err_s.contains("sender_device_key"), "{err_s}");

        // Wrong recipient fails ECDH + signature verification with recipient key/prekey hint.
        let err_r = open_ec(&mallory, &alice.device_public_compact(), &sealed).unwrap_err();
        let err_rs = err_r.to_string();
        assert!(err_rs.contains("signature verification failed"), "{err_rs}");
        assert!(err_rs.contains("recipient_prekey"), "{err_rs}");

        // Tampering with ciphertext fails signature check before decryption.
        let mut tampered = NgmOuterMessage::decode(&sealed).unwrap();
        tampered.encrypted_payload[0] ^= 0xff;
        assert!(open_ec(&bob, &alice.device_public_compact(), &tampered.encode()).is_err());
    }

    #[test]
    fn open_ec_accepts_synthetic_apple_peer_envelopes_with_and_without_counter_and_padding() {
        let apple_peer = NgmIdentity::generate().unwrap();
        let enclave = NgmIdentity::generate().unwrap();

        for (case_name, inner_wire) in [
            (
                "unpadded_omitted_counter",
                NgmInnerMessage {
                    message: b"hello from non-tetra apple peer".to_vec(),
                    counter: 0,
                    has_counter: false,
                    kt_gossip_data: None,
                    debug_info: None,
                }
                .encode(),
            ),
            (
                "padded_with_field15_and_debug_info",
                crate::tetra::pad_message(
                    &NgmInnerMessage {
                        message: b"padded payload with debugInfo".to_vec(),
                        counter: 7,
                        has_counter: true,
                        kt_gossip_data: Some(b"sth".to_vec()),
                        debug_info: Some(b"ios-legacy".to_vec()),
                    }
                    .encode(),
                ),
            ),
        ] {
            let raw_eph = p256::random_scalar();
            let (eph_sk, eph_pub) = NgmIdentity::normalize_scalar(&raw_eph).unwrap();
            let dh = p256::ecdh(&eph_sk, &enclave.prekey_public_compact()).unwrap();
            let (key, iv) = ref_lastpawn_hkdf(&dh);
            let ct = aes256_ctr_xor(&key, &iv, &inner_wire);
            let sig_blob = format_signature_blob(
                &dh,
                &enclave.prekey_public_compact(),
                &eph_pub,
                &enclave.device_public_compact(),
                &ct,
            );
            let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
            let sig = p256::ecdsa_sign_raw(apple_peer.device_scalar(), &digest).unwrap();
            let validator = compute_key_validator(
                &apple_peer.device_public_compact(),
                &enclave.device_public_compact(),
                &enclave.prekey_public_compact(),
            );
            let outer = NgmOuterMessage {
                encrypted_payload: ct,
                ephemeral_public_key: eph_pub.to_vec(),
                signature: sig.to_vec(),
                tetra_message: None,
                key_validator: Some(validator.to_vec()),
            };

            let opened = open_ec(&enclave, &apple_peer.device_public_compact(), &outer.encode())
                .unwrap_or_else(|e| panic!("case {case_name} failed: {e}"));
            if case_name == "unpadded_omitted_counter" {
                assert_eq!(opened.message, b"hello from non-tetra apple peer");
                assert!(!opened.has_counter);
                assert_eq!(opened.counter, 0);
            } else {
                assert_eq!(opened.message, b"padded payload with debugInfo");
                assert!(opened.has_counter);
                assert_eq!(opened.counter, 7);
                assert_eq!(opened.kt_gossip_data.as_deref(), Some(&b"sth"[..]));
                assert_eq!(opened.debug_info.as_deref(), Some(&b"ios-legacy"[..]));
            }
        }
    }

    #[test]
    fn wire_type_4_errors_distinguish_outer_and_inner_decode() {
        // Tag 0x0c -> field 1, wire type 4 (deprecated group end).
        let outer_err = NgmOuterMessage::decode(&[0x0c]).unwrap_err().to_string();
        assert!(
            outer_err.contains("outer") && outer_err.contains("unsupported wire type 4"),
            "unexpected outer error: {outer_err}"
        );
        let inner_err = NgmInnerMessage::decode(&[0x0c]).unwrap_err().to_string();
        assert!(
            inner_err.contains("inner") && inner_err.contains("unsupported wire type 4"),
            "unexpected inner error: {inner_err}"
        );

        // Encrypting garbage inner bytes with a valid signature fails in inner decode,
        // proving signature verification ran first and error clearly identifies inner decode.
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let raw_eph = p256::random_scalar();
        let (eph_sk, eph_pub) = NgmIdentity::normalize_scalar(&raw_eph).unwrap();
        let dh = p256::ecdh(&eph_sk, &bob.prekey_public_compact()).unwrap();
        let (key, iv) = derive_ec_key_and_iv(&dh);
        let ct = aes256_ctr_xor(&key, &iv, &[0x0c, 0x00, 0x00]);
        let sig_blob = format_signature_blob(
            &dh,
            &bob.prekey_public_compact(),
            &eph_pub,
            &bob.device_public_compact(),
            &ct,
        );
        let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
        let sig = p256::ecdsa_sign_raw(alice.device_scalar(), &digest).unwrap();
        let outer = NgmOuterMessage {
            encrypted_payload: ct,
            ephemeral_public_key: eph_pub.to_vec(),
            signature: sig.to_vec(),
            tetra_message: None,
            key_validator: None,
        };
        let err = open_ec(&bob, &alice.device_public_compact(), &outer.encode())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("inner") && err.contains("unsupported wire type 4"),
            "expected inner wire type 4 error, got: {err}"
        );
    }

    #[test]
    fn seal_ec_roundtrip_across_padding_boundary_lengths() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        for len in [0usize, 1, 2, 13, 14, 15, 16, 17, 31, 32, 33, 64, 127, 255] {
            let payload: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
            let sealed = seal_ec(
                &alice,
                &bob.device_public_compact(),
                &bob.prekey_public_compact(),
                &payload,
                (len as u32) + 1,
            )
            .unwrap();
            let opened = open_ec(&bob, &alice.device_public_compact(), &sealed).unwrap();
            assert_eq!(opened.message, payload);
            assert_eq!(opened.counter, (len as u32) + 1);
            assert!(opened.has_counter);
        }
    }

    #[test]
    fn recv_counter_window_allows_out_of_order_and_blocks_replays() {
        let mut win = RecvCounterWindow::new();
        win.check_and_accept(10).unwrap();
        win.check_and_accept(12).unwrap();
        win.check_and_accept(11).unwrap();
        // Replays must fail.
        assert!(win.check_and_accept(10).is_err());
        assert!(win.check_and_accept(11).is_err());
        assert!(win.check_and_accept(12).is_err());
        // Advancing past 64 evicts old counters.
        win.check_and_accept(100).unwrap();
        assert!(win.check_and_accept(35).is_err());
        win.check_and_accept(37).unwrap();
    }
}
