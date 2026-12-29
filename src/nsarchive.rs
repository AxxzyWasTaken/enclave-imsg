//! Deterministic Apple `NSKeyedArchiver`, `streamtyped` `NSAttributedString`,
//! and `SecurityFoundation` IES P-256/P-384 codecs (`src/nsarchive.rs`).
//!
//! # Components
//!
//! 1. **`NSKeyedArchiver` decoder & encoder** ([`expand_root`],
//!    [`NsKeyedArchiveBuilder`]): expands `$archiver` / `$top` / `$objects` /
//!    `CF$UID` graphs with cycle detection and strict depth/node budgets, and
//!    writes deterministic `bplist00` archives for `LPLinkMetadata`,
//!    `NSAttributedString` (`ati`), and `SFIESCiphertext`.
//! 2. **`streamtyped` `NSAttributedString` codec**
//!    ([`StreamtypedAttributedString`], [`parse_streamtyped_attributed_string`],
//!    [`encode_streamtyped_attributed_string`]): parses and emits Apple's
//!    legacy `NSArchiver` typed-stream attributed strings used in CloudKit
//!    `MessageEncryptedV3` (`msgProto` field 4).
//! 3. **Apple IES P-256 / P-384 codec** ([`IesCiphertext`], [`ies_encrypt_p256`],
//!    [`ies_decrypt_p256`], [`ies_encrypt_p384`], [`ies_decrypt_p384`],
//!    [`encode_ies_archive`], [`parse_ies_archive`]): ANSI X9.63 KDF +
//!    AES-256-GCM (16-byte IV/tag) used for Octagon TLK shares.

use crate::error::{IMessageError, Result};
use crate::messages::{write_bplist, BValue};
use aes_gcm::aead::generic_array::typenum::U16;
use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit};
use flate2::read::GzDecoder;
use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read as _;
use zeroize::Zeroize;

/// Maximum recursion depth allowed when expanding an `NSKeyedArchiver` graph.
const MAX_ARCHIVE_DEPTH: usize = 64;

/// Maximum total object expansions allowed per archive (anti-billion-laughs guard).
const MAX_ARCHIVE_NODES: usize = 65_536;

/// Maximum serialized `streamtyped` input size (16 MiB).
const MAX_STREAMTYPED_LEN: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// NSKeyedArchiver decoder
// ---------------------------------------------------------------------------

/// Expand an `NSKeyedArchiver` binary (or XML) plist into a resolved
/// [`plist::Value`] tree by following `$top.root` through `$objects`.
///
/// Enforces cycle detection, maximum depth (`64`), and maximum node visits
/// (`65_536`) so hostile or malformed archives cannot trigger stack overflow or
/// exponential blowup.
pub fn expand_root(archive_bytes: &[u8]) -> Result<plist::Value> {
    let val: plist::Value = plist::from_bytes(archive_bytes)
        .map_err(|e| IMessageError::Plist(format!("NSKeyedArchiver plist: {e}")))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver root is not a dictionary".into()))?;

    let archiver = dict
        .get("$archiver")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("missing $archiver".into()))?;
    if archiver != "NSKeyedArchiver" {
        return Err(IMessageError::Plist(format!(
            "unexpected $archiver '{archiver}'"
        )));
    }

    let objects = dict
        .get("$objects")
        .and_then(plist::Value::as_array)
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver missing $objects array".into()))?;

    let top = dict
        .get("$top")
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver missing $top dict".into()))?;

    let mut ctx = ExpandCtx {
        objects,
        visiting: HashSet::new(),
        nodes_visited: 0,
    };
    if let Some(root_val) = top.get("root") {
        return ctx.expand_value(root_val, 0);
    }
    if top.is_empty() {
        return Err(IMessageError::Plist("NSKeyedArchiver $top is empty".into()));
    }
    // Apple SecurityFoundation (e.g. SFIESCiphertext in CKKS TlkShare.wrappedkey)
    // stores the archived object's fields directly in `$top` without a `"root"` key.
    let mut expanded_top = plist::Dictionary::new();
    for (k, v) in top {
        if !ctx.is_null_uid(v) {
            expanded_top.insert(k.clone(), ctx.expand_value(v, 0)?);
        }
    }
    Ok(plist::Value::Dictionary(expanded_top))
}

struct ExpandCtx<'a> {
    objects: &'a [plist::Value],
    visiting: HashSet<usize>,
    nodes_visited: usize,
}

impl<'a> ExpandCtx<'a> {
    fn extract_uid(val: &plist::Value) -> Option<usize> {
        if let Some(uid) = val.as_uid() {
            return usize::try_from(uid.get()).ok();
        }
        if let Some(d) = val.as_dictionary() {
            if d.len() == 1 {
                if let Some(v) = d.get("CF$UID").and_then(plist::Value::as_unsigned_integer) {
                    return usize::try_from(v).ok();
                }
            }
        }
        None
    }

    fn resolve_classname(&self, obj_dict: &plist::Dictionary) -> Option<String> {
        let class_uid = obj_dict.get("$class").and_then(Self::extract_uid)?;
        let class_dict = self.objects.get(class_uid)?.as_dictionary()?;
        class_dict
            .get("$classname")
            .and_then(plist::Value::as_string)
            .map(str::to_owned)
    }

    fn is_null_uid(&self, val: &plist::Value) -> bool {
        let Some(uid) = Self::extract_uid(val) else {
            return false;
        };
        if uid == 0 {
            return self
                .objects
                .first()
                .and_then(plist::Value::as_string)
                .is_none_or(|s| s == "$null");
        }
        self.objects
            .get(uid)
            .and_then(plist::Value::as_string)
            .is_some_and(|s| s == "$null")
    }

    fn expand_uid(&mut self, uid: usize, depth: usize) -> Result<plist::Value> {
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum nesting depth exceeded".into(),
            ));
        }
        self.nodes_visited += 1;
        if self.nodes_visited > MAX_ARCHIVE_NODES {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum object budget exceeded".into(),
            ));
        }
        let target = self.objects.get(uid).ok_or_else(|| {
            IMessageError::Plist(format!("NSKeyedArchiver UID {uid} out of bounds"))
        })?;
        if !self.visiting.insert(uid) {
            return Err(IMessageError::Plist(format!(
                "NSKeyedArchiver reference cycle at UID {uid}"
            )));
        }
        let result = self.expand_object(target, depth + 1);
        self.visiting.remove(&uid);
        result
    }

    fn expand_value(&mut self, val: &plist::Value, depth: usize) -> Result<plist::Value> {
        if let Some(uid) = Self::extract_uid(val) {
            return self.expand_uid(uid, depth);
        }
        self.expand_object(val, depth)
    }

    fn expand_object(&mut self, val: &plist::Value, depth: usize) -> Result<plist::Value> {
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum nesting depth exceeded".into(),
            ));
        }
        match val {
            plist::Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    if !self.is_null_uid(item) {
                        out.push(self.expand_value(item, depth + 1)?);
                    }
                }
                Ok(plist::Value::Array(out))
            }
            plist::Value::Dictionary(d) => {
                let classname = self.resolve_classname(d);
                match classname.as_deref() {
                    Some("NSString" | "NSMutableString") => {
                        if let Some(s) = d.get("NS.string") {
                            return self.expand_value(s, depth + 1);
                        }
                    }
                    Some("NSData" | "NSMutableData") => {
                        if let Some(b) = d.get("NS.data") {
                            return self.expand_value(b, depth + 1);
                        }
                    }
                    Some(
                        "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" | "NSOrderedSet"
                        | "NSMutableOrderedSet",
                    ) => {
                        if let Some(items) = d.get("NS.objects").and_then(plist::Value::as_array) {
                            let mut out = Vec::with_capacity(items.len());
                            for item in items {
                                if !self.is_null_uid(item) {
                                    out.push(self.expand_value(item, depth + 1)?);
                                }
                            }
                            return Ok(plist::Value::Array(out));
                        }
                    }
                    Some("NSDictionary" | "NSMutableDictionary") => {
                        if let (Some(keys), Some(vals)) = (
                            d.get("NS.keys").and_then(plist::Value::as_array),
                            d.get("NS.objects").and_then(plist::Value::as_array),
                        ) {
                            let mut out = plist::Dictionary::new();
                            for (k, v) in keys.iter().zip(vals.iter()) {
                                let ek = self.expand_value(k, depth + 1)?;
                                if let Some(ks) = ek.as_string() {
                                    if !self.is_null_uid(v) {
                                        let ev = self.expand_value(v, depth + 1)?;
                                        out.insert(ks.to_owned(), ev);
                                    }
                                }
                            }
                            return Ok(plist::Value::Dictionary(out));
                        }
                    }
                    Some("NSURL") => {
                        let rel = d
                            .get("NS.relative")
                            .filter(|v| !self.is_null_uid(v))
                            .map(|v| self.expand_value(v, depth + 1))
                            .transpose()?
                            .and_then(|v| v.into_string());
                        let base = d
                            .get("NS.base")
                            .filter(|v| !self.is_null_uid(v))
                            .map(|v| self.expand_value(v, depth + 1))
                            .transpose()?
                            .and_then(|v| v.into_string());
                        if let Some(r) = rel {
                            let resolved = match base {
                                Some(b) if !r.contains("://") => {
                                    format!("{}/{}", b.trim_end_matches('/'), r.trim_start_matches('/'))
                                }
                                _ => r,
                            };
                            return Ok(plist::Value::String(resolved));
                        }
                    }
                    Some("NSDate") => {
                        if let Some(t) = d.get("NS.time") {
                            return self.expand_value(t, depth + 1);
                        }
                    }
                    Some("NSUUID") => {
                        if let Some(b) = d.get("NS.uuidbytes") {
                            return self.expand_value(b, depth + 1);
                        }
                    }
                    _ => {}
                }

                let mut out = plist::Dictionary::new();
                if let Some(cls) = classname {
                    out.insert("$classname".into(), plist::Value::String(cls));
                }
                for (k, v) in d {
                    if k == "$class" || self.is_null_uid(v) {
                        continue;
                    }
                    let expanded = self.expand_value(v, depth + 1)?;
                    out.insert(k.clone(), expanded);
                }
                Ok(plist::Value::Dictionary(out))
            }
            plist::Value::String(s) if s == "$null" => Ok(plist::Value::String(String::new())),
            other => Ok(other.clone()),
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic NSKeyedArchiver encoder
// ---------------------------------------------------------------------------

/// Deterministic `NSKeyedArchiver` binary plist builder.
///
/// Assigns sequential UIDs starting from `0` (`"$null"`), deduplicates class
/// descriptors, and serializes via [`crate::messages::write_bplist`].
pub struct NsKeyedArchiveBuilder {
    objects: Vec<BValue>,
    classes: HashMap<String, u64>,
}

impl Default for NsKeyedArchiveBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl NsKeyedArchiveBuilder {
    /// Create a fresh archive builder with object `0` initialized to `"$null"`.
    pub fn new() -> Self {
        Self {
            objects: vec![BValue::str("$null")],
            classes: HashMap::new(),
        }
    }

    /// Append a raw [`BValue`] to `$objects` and return its UID.
    pub fn add_value(&mut self, val: BValue) -> u64 {
        let uid = self.objects.len() as u64;
        self.objects.push(val);
        uid
    }

    /// Append a UTF-8 string to `$objects` and return its UID.
    pub fn add_string(&mut self, s: &str) -> u64 {
        self.add_value(BValue::str(s))
    }

    /// Append raw bytes to `$objects` and return its UID.
    pub fn add_data(&mut self, data: &[u8]) -> u64 {
        self.add_value(BValue::data(data))
    }

    /// Register (or reuse) an Objective-C `$class` descriptor (`$classes` +
    /// `$classname`) and return its UID.
    pub fn intern_class(&mut self, classname: &str, superclasses: &[&str]) -> u64 {
        if let Some(&uid) = self.classes.get(classname) {
            return uid;
        }
        let mut chain = Vec::with_capacity(1 + superclasses.len());
        chain.push(BValue::str(classname));
        for sc in superclasses {
            chain.push(BValue::str(sc));
        }
        let uid = self.add_value(BValue::Dict(vec![
            ("$classes".into(), BValue::Array(chain)),
            ("$classname".into(), BValue::str(classname)),
        ]));
        self.classes.insert(classname.to_owned(), uid);
        uid
    }

    /// Encode an `NSURL` object (`NS.base = $null`, `NS.relative = url`).
    pub fn add_nsurl(&mut self, url: &str) -> u64 {
        let rel_uid = self.add_string(url);
        let cls_uid = self.intern_class("NSURL", &["NSObject"]);
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            ("NS.base".into(), BValue::Uid(0)),
            ("NS.relative".into(), BValue::Uid(rel_uid)),
        ]))
    }

    /// Encode an `NSArray` object containing the given child UIDs.
    pub fn add_nsarray(&mut self, items: Vec<u64>) -> u64 {
        let cls_uid = self.intern_class("NSArray", &["NSObject"]);
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            (
                "NS.objects".into(),
                BValue::Array(items.into_iter().map(BValue::Uid).collect()),
            ),
        ]))
    }

    /// Encode an `NSDictionary` object from `(key_uid, value_uid)` pairs.
    pub fn add_nsdict(&mut self, entries: Vec<(u64, u64)>) -> u64 {
        let cls_uid = self.intern_class("NSDictionary", &["NSObject"]);
        let mut keys = Vec::with_capacity(entries.len());
        let mut vals = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            keys.push(BValue::Uid(k));
            vals.push(BValue::Uid(v));
        }
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            ("NS.keys".into(), BValue::Array(keys)),
            ("NS.objects".into(), BValue::Array(vals)),
        ]))
    }

    /// Encode an arbitrary Objective-C keyed object with `$class = class_uid`.
    pub fn add_object(&mut self, class_uid: u64, mut fields: Vec<(String, BValue)>) -> u64 {
        fields.insert(0, ("$class".into(), BValue::Uid(class_uid)));
        self.add_value(BValue::Dict(fields))
    }

    /// Finalize the archive into a deterministic `bplist00` byte vector with
    /// `$top.root = root_uid`.
    pub fn finish(self, root_uid: u64) -> Vec<u8> {
        let root = BValue::Dict(vec![
            ("$archiver".into(), BValue::str("NSKeyedArchiver")),
            ("$objects".into(), BValue::Array(self.objects)),
            (
                "$top".into(),
                BValue::Dict(vec![("root".into(), BValue::Uid(root_uid))]),
            ),
            ("$version".into(), BValue::UInt(100_000)),
        ]);
        write_bplist(&root)
    }
}

// ---------------------------------------------------------------------------
// streamtyped NSAttributedString codec (NSArchiver typed-stream format)
// ---------------------------------------------------------------------------

/// One attribute run inside a `streamtyped` `NSAttributedString`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamtypedAttributeRun {
    /// Character/UTF-16 offset where this attribute run starts.
    pub location: usize,
    /// Length of this attribute run.
    pub length: usize,
    /// Key-value attributes applied to this span.
    pub attributes: BTreeMap<String, String>,
}

/// Decoded rich-text span derived from an `NSAttributedString` (`streamtyped`
/// or `NSKeyedArchiver`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttributedSpan {
    /// UTF-16 code-unit offset where this span begins.
    pub location: usize,
    /// UTF-16 code-unit length of this span.
    pub length: usize,
    /// UTF-8 substring covered by this span.
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub link: Option<String>,
    pub mention_uri: Option<String>,
    pub text_effect_id: Option<u64>,
    pub file_transfer_guid: Option<String>,
    pub message_part: Option<u64>,
}

/// Decoded `streamtyped` or `NSKeyedArchiver` `NSAttributedString`
/// (CloudKit `msgProto` field 4, `chat.db` `attributedBody`, or edit payloads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamtypedAttributedString {
    /// Decoded UTF-8 message text.
    pub text: String,
    /// Decoded attribute runs (if present).
    pub runs: Vec<StreamtypedAttributeRun>,
}

impl StreamtypedAttributedString {
    /// Project the attributed string into typed [`AttributedSpan`] values
    /// (bold/italic/underline/strikethrough, inline links, mentions, text
    /// effects, file transfer GUIDs, and message part indices).
    ///
    /// Always preserves plain text fallback: if `runs` is empty and `text` is
    /// non-empty, returns a single plain span covering the entire text so
    /// messages never render blank.
    pub fn rich_spans(&self) -> Vec<AttributedSpan> {
        let utf16: Vec<u16> = self.text.encode_utf16().collect();
        if self.runs.is_empty() {
            if self.text.is_empty() {
                return Vec::new();
            }
            return vec![AttributedSpan {
                location: 0,
                length: utf16.len(),
                text: self.text.clone(),
                ..Default::default()
            }];
        }

        let mut spans = Vec::with_capacity(self.runs.len());
        for run in &self.runs {
            let start = run.location.min(utf16.len());
            let end = start.saturating_add(run.length).min(utf16.len());
            let span_text = if end > start {
                String::from_utf16_lossy(&utf16[start..end])
            } else {
                String::new()
            };
            let flag = |key: &str| {
                run.attributes
                    .get(key)
                    .is_some_and(|v| parse_attr_truthy(v))
            };
            let link = run
                .attributes
                .get("__kIMLinkAttributeName")
                .or_else(|| run.attributes.get("NSLink"))
                .or_else(|| run.attributes.get("NSLinkAttributeName"))
                .or_else(|| run.attributes.get("__kIMDataDetectedAttributeName"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let mention_uri = run
                .attributes
                .get("__kIMMentionConfirmedMention")
                .or_else(|| run.attributes.get("__kIMMentionAttributeName"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let text_effect_id = run
                .attributes
                .get("__kIMTextEffectAttributeName")
                .and_then(|v| parse_text_effect_id(v));
            let file_transfer_guid = run
                .attributes
                .get("__kIMFileTransferGUIDAttributeName")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let message_part = run
                .attributes
                .get("__kIMMessagePartAttributeName")
                .and_then(|v| v.trim().parse::<u64>().ok());

            spans.push(AttributedSpan {
                location: start,
                length: end.saturating_sub(start),
                text: span_text,
                bold: flag("__kIMTextBoldAttributeName"),
                italic: flag("__kIMTextItalicAttributeName"),
                underline: flag("__kIMTextUnderlineAttributeName"),
                strikethrough: flag("__kIMTextStrikethroughAttributeName"),
                link,
                mention_uri,
                text_effect_id,
                file_transfer_guid,
                message_part,
            });
        }
        spans
    }

    /// Return all unique `__kIMFileTransferGUIDAttributeName` attachment GUIDs
    /// present in the decoded attribute runs.
    pub fn file_transfer_guids(&self) -> Vec<String> {
        let mut out = Vec::new();
        for run in &self.runs {
            if let Some(g) = run.attributes.get("__kIMFileTransferGUIDAttributeName") {
                let t = g.trim();
                if !t.is_empty() && !out.iter().any(|e: &String| e.eq_ignore_ascii_case(t)) {
                    out.push(t.to_owned());
                }
            }
        }
        out
    }

    /// Return non-empty plain-text fallback content, stripping attachment
    /// replacement glyphs (`U+FFFC`) when surrounding text exists.
    pub fn fallback_text(&self) -> Option<String> {
        if self.text.is_empty() {
            return None;
        }
        let cleaned = self.text.replace('\u{fffc}', "");
        let trimmed = cleaned.trim();
        if !trimmed.is_empty() {
            Some(cleaned)
        } else {
            Some(self.text.clone())
        }
    }
}

fn parse_attr_truthy(v: &str) -> bool {
    let t = v.trim();
    if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes") {
        return true;
    }
    if let Ok(n) = t.parse::<i64>() {
        return n != 0;
    }
    false
}

fn parse_text_effect_id(v: &str) -> Option<u64> {
    let t = v.trim();
    if let Ok(id) = t.parse::<u64>() {
        return (id > 0).then_some(id);
    }
    match t.to_ascii_lowercase().as_str() {
        "big" => Some(1),
        "small" => Some(2),
        "shake" => Some(3),
        "nod" => Some(4),
        "explode" => Some(5),
        "ripple" => Some(6),
        "bloom" => Some(7),
        "jitter" => Some(8),
        _ => None,
    }
}

/// Canonical Apple `streamtyped` header for an `NSAttributedString` wrapping
/// an `NSString` (`\x04\x0bstreamtyped` + version 1000 + class descriptors).
const STREAMTYPED_MAGIC: &[u8] = b"\x04\x0bstreamtyped";
const STREAMTYPED_NSATTRIBUTED_PREFIX: &[u8] =
    b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+";

fn encode_typedstream_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x81);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u32).to_le_bytes());
    }
}

fn read_typedstream_len(data: &[u8], pos: &mut usize) -> Result<usize> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| IMessageError::Plist("streamtyped truncated length".into()))?;
    *pos += 1;
    match first {
        0x00..=0x7f => Ok(usize::from(first)),
        0x81 => {
            let end = *pos + 2;
            let bytes = data
                .get(*pos..end)
                .ok_or_else(|| IMessageError::Plist("streamtyped truncated u16 len".into()))?;
            *pos = end;
            Ok(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        }
        0x82 | 0x83 => {
            let end = *pos + 4;
            let bytes = data
                .get(*pos..end)
                .ok_or_else(|| IMessageError::Plist("streamtyped truncated u32 len".into()))?;
            *pos = end;
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            usize::try_from(v)
                .map_err(|_| IMessageError::Plist("streamtyped length overflow".into()))
        }
        other => Err(IMessageError::Plist(format!(
            "streamtyped unsupported length prefix 0x{other:02x}"
        ))),
    }
}

/// Encode text and optional attribute runs as an Apple `streamtyped`
/// `NSAttributedString` binary blob.
pub fn encode_streamtyped_attributed_string(
    text: &str,
    runs: &[StreamtypedAttributeRun],
) -> Vec<u8> {
    let text_bytes = text.as_bytes();
    let mut out = Vec::with_capacity(STREAMTYPED_NSATTRIBUTED_PREFIX.len() + text_bytes.len() + 32);
    out.extend_from_slice(STREAMTYPED_NSATTRIBUTED_PREFIX);
    encode_typedstream_len(&mut out, text_bytes.len());
    out.extend_from_slice(text_bytes);
    out.push(0x86); // end NSString

    // Encode run table when provided.
    if !runs.is_empty() {
        out.extend_from_slice(b"\x84\x01iI");
        encode_typedstream_len(&mut out, runs.len());
        for run in runs {
            encode_typedstream_len(&mut out, run.location);
            encode_typedstream_len(&mut out, run.length);
            encode_typedstream_len(&mut out, run.attributes.len());
            for (k, v) in &run.attributes {
                encode_typedstream_len(&mut out, k.len());
                out.extend_from_slice(k.as_bytes());
                encode_typedstream_len(&mut out, v.len());
                out.extend_from_slice(v.as_bytes());
            }
        }
    }
    out.push(0x86); // end NSAttributedString
    out
}

/// Parse an Apple `streamtyped` `NSAttributedString` blob (such as CloudKit
/// `MessageEncryptedV3` `msgProto` field 4).
pub fn parse_streamtyped_attributed_string(data: &[u8]) -> Result<StreamtypedAttributedString> {
    if data.len() > MAX_STREAMTYPED_LEN {
        return Err(IMessageError::Plist("streamtyped blob too large".into()));
    }
    if !data.starts_with(STREAMTYPED_MAGIC) {
        return Err(IMessageError::Plist(
            "not an Apple streamtyped NSAttributedString".into(),
        ));
    }

    // Locate the NSString/NSMutableString content marker `\x01+` after the string class token.
    let search_start = data
        .windows(15)
        .position(|w| w == b"NSMutableString")
        .map(|p| p + 15)
        .or_else(|| data.windows(8).position(|w| w == b"NSString").map(|p| p + 8))
        .unwrap_or(STREAMTYPED_MAGIC.len());

    let marker_rel = data[search_start..]
        .windows(2)
        .position(|w| w == [0x01, b'+'])
        .ok_or_else(|| {
            IMessageError::Plist("streamtyped missing NSString '\\x01+' marker".into())
        })?;
    let mut pos = search_start + marker_rel + 2;
    let text_len = read_typedstream_len(data, &mut pos)?;
    let text_end = pos
        .checked_add(text_len)
        .ok_or_else(|| IMessageError::Plist("streamtyped string length overflow".into()))?;
    let text_slice = data
        .get(pos..text_end)
        .ok_or_else(|| IMessageError::Plist("streamtyped truncated UTF-8 body".into()))?;
    let text = String::from_utf8(text_slice.to_vec())
        .map_err(|e| IMessageError::Plist(format!("streamtyped invalid UTF-8: {e}")))?;
    pos = text_end;

    // Parse optional encoded runs:
    // 1. Compact synthetic run table right after `\x86\x84\x01iI`.
    // 2. Real Apple `NSArchiver` `streamtyped` `NSDictionary` attribute runs.
    let mut runs = Vec::new();
    if data.get(pos..pos + 5) == Some(b"\x86\x84\x01iI") {
        pos += 5;
        if let Ok(run_count) = read_typedstream_len(data, &mut pos) {
            let capped = run_count.min(4096);
            for _ in 0..capped {
                let Ok(location) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let Ok(length) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let Ok(attr_count) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let mut attributes = BTreeMap::new();
                for _ in 0..attr_count.min(256) {
                    let Ok(klen) = read_typedstream_len(data, &mut pos) else {
                        break;
                    };
                    let Some(kb) = data.get(pos..pos.saturating_add(klen)) else {
                        break;
                    };
                    pos += klen;
                    let Ok(vlen) = read_typedstream_len(data, &mut pos) else {
                        break;
                    };
                    let Some(vb) = data.get(pos..pos.saturating_add(vlen)) else {
                        break;
                    };
                    pos += vlen;
                    if let (Ok(k), Ok(v)) = (std::str::from_utf8(kb), std::str::from_utf8(vb)) {
                        attributes.insert(k.to_owned(), v.to_owned());
                    }
                }
                runs.push(StreamtypedAttributeRun {
                    location,
                    length,
                    attributes,
                });
            }
        }
    } else if pos < data.len() {
        let utf16_len = text.encode_utf16().count();
        runs = parse_apple_streamtyped_runs(&data[pos..], utf16_len);
    }

    Ok(StreamtypedAttributedString { text, runs })
}

const KNOWN_STREAMTYPED_ATTR_KEYS: &[&str] = &[
    "__kIMTextBoldAttributeName",
    "__kIMTextItalicAttributeName",
    "__kIMTextUnderlineAttributeName",
    "__kIMTextStrikethroughAttributeName",
    "__kIMLinkAttributeName",
    "__kIMMentionConfirmedMention",
    "__kIMMentionAttributeName",
    "__kIMTextEffectAttributeName",
    "__kIMTextStyleAttributeName",
    "__kIMFileTransferGUIDAttributeName",
    "__kIMMessagePartAttributeName",
    "__kIMBaseWritingDirectionAttributeName",
    "__kIMDataDetectedAttributeName",
    "NSLinkAttributeName",
    "NSLink",
];

fn is_known_attr_key(s: &str) -> bool {
    KNOWN_STREAMTYPED_ATTR_KEYS.contains(&s)
        || (s.starts_with("__kIM") && s.ends_with("AttributeName") && s.len() <= 80)
}

fn try_read_typedstream_string<'a>(buf: &'a [u8], pos: usize) -> Option<(&'a str, usize)> {
    let mut p = pos;
    let b = *buf.get(p)?;
    if b == b'+' || b == 0x96 {
        p += 1;
    } else if b == 0x01 && buf.get(p + 1) == Some(&b'+') {
        p += 2;
    } else {
        return None;
    }
    let len = read_typedstream_len(buf, &mut p).ok()?;
    if len == 0 || len > 4096 {
        return None;
    }
    let end = p.checked_add(len)?;
    let slice = buf.get(p..end)?;
    let s = std::str::from_utf8(slice).ok()?;
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    Some((s, end))
}

fn try_read_typedstream_number(buf: &[u8], pos: usize) -> Option<(String, usize)> {
    if buf.get(pos..pos + 2) != Some(&[0x84, 0x01]) {
        return None;
    }
    let ty = *buf.get(pos + 2)?;
    let mut p = pos + 3;
    match ty {
        b'i' | b'I' | b'q' | b'Q' | b'l' | b'L' | b's' | b'S' | b'c' | b'C' | b'B' => {
            let v = read_typedstream_len(buf, &mut p).ok()?;
            Some((v.to_string(), p))
        }
        b'd' => {
            let bytes = buf.get(p..p + 8)?;
            let f = f64::from_le_bytes(bytes.try_into().ok()?);
            if f.is_finite() {
                Some((format!("{f}"), p + 8))
            } else {
                None
            }
        }
        b'f' => {
            let bytes = buf.get(p..p + 4)?;
            let f = f32::from_le_bytes(bytes.try_into().ok()?);
            if f.is_finite() {
                Some((format!("{f}"), p + 4))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Extract attribute runs from real Apple `NSArchiver` `streamtyped` tails
/// (post-`NSString` `NSDictionary` runs). Always panic-free and bounded.
fn parse_apple_streamtyped_runs(tail: &[u8], text_utf16_len: usize) -> Vec<StreamtypedAttributeRun> {
    if tail.len() < 8 {
        return Vec::new();
    }

    // Locate all occurrences of known iMessage / Foundation attribute keys in the tail.
    let mut key_hits: Vec<(usize, usize, String)> = Vec::new();
    let mut i = 0usize;
    while i < tail.len() && key_hits.len() < 1024 {
        if matches!(tail[i], b'+' | 0x96) {
            if let Some((s, end)) = try_read_typedstream_string(tail, i) {
                if is_known_attr_key(s) {
                    key_hits.push((i, end, s.to_owned()));
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    if key_hits.is_empty() {
        return Vec::new();
    }

    // Partition attribute key hits into runs whenever a run boundary marker
    // (`NSDictionary` class header or `\x86\x92\x84\x84\x01i` / `\x86\x92\x84\x95` /
    // `\x84\x02iI` run-length header) appears between consecutive keys.
    let mut segments: Vec<(Option<usize>, Vec<(usize, usize, String)>)> = Vec::new();
    let mut prev_end = 0usize;
    for hit in key_hits {
        let gap = &tail[prev_end..hit.0];
        let run_len_hint = extract_streamtyped_run_length(gap, text_utf16_len);
        let starts_new_run = segments.is_empty()
            || run_len_hint.is_some()
            || gap.windows(12).any(|w| w == b"NSDictionary")
            || gap.windows(3).any(|w| w == [0x86, 0x86, 0x92]);
        if starts_new_run {
            segments.push((run_len_hint, vec![hit.clone()]));
        } else if let Some(last) = segments.last_mut() {
            last.1.push(hit.clone());
        }
        prev_end = hit.1;
    }

    let mut runs = Vec::with_capacity(segments.len());
    let mut cursor = 0usize;
    for (seg_idx, (len_hint, hits)) in segments.iter().enumerate() {
        let seg_limit = segments
            .get(seg_idx + 1)
            .and_then(|(_, next_hits)| next_hits.first())
            .map_or(tail.len(), |(start, _, _)| *start);
        let mut attributes = BTreeMap::new();
        for (k_idx, (_k_start, k_end, key_name)) in hits.iter().enumerate() {
            let val_end = hits
                .get(k_idx + 1)
                .map_or(seg_limit, |(next_start, _, _)| *next_start)
                .min(k_end.saturating_add(512));
            let val_slice = &tail[*k_end..val_end];
            if let Some(val) = extract_streamtyped_attr_value(val_slice, key_name) {
                attributes.insert(key_name.clone(), val);
            }
        }
        if attributes.is_empty() {
            continue;
        }
        let location = cursor.min(text_utf16_len);
        let remaining = text_utf16_len.saturating_sub(location);
        let is_last_segment = seg_idx + 1 == segments.len();
        let length = match len_hint {
            Some(l) if *l > 0 => (*l).min(remaining),
            _ if segments.len() == 1 || is_last_segment => remaining,
            _ => 0,
        };
        cursor = location.saturating_add(length).min(text_utf16_len);
        runs.push(StreamtypedAttributeRun {
            location,
            length,
            attributes,
        });
    }
    runs
}

/// Detect Apple's typedstream `(run_length, ...)` marker right before an
/// `NSDictionary` run (e.g. `\x84\x02iI<len>` or `\x84\x01I<len>` or `\x92\x84\x95<len>`).
fn extract_streamtyped_run_length(gap: &[u8], max_len: usize) -> Option<usize> {
    if max_len == 0 || gap.len() < 4 {
        return None;
    }
    // Check from the end of `gap` backwards so we pick the closest run header.
    for idx in (0..gap.len().saturating_sub(2)).rev() {
        if gap.get(idx..idx + 4) == Some(b"\x84\x02iI")
            || gap.get(idx..idx + 4) == Some(b"\x84\x02II")
        {
            let mut p = idx + 4;
            if let Ok(len) = read_typedstream_len(gap, &mut p) {
                if (1..=max_len).contains(&len) {
                    return Some(len);
                }
            }
        } else if gap.get(idx..idx + 3) == Some(b"\x84\x01I")
            || gap.get(idx..idx + 3) == Some(b"\x92\x84\x95")
        {
            let mut p = idx + 3;
            if let Ok(len) = read_typedstream_len(gap, &mut p) {
                if (1..=max_len).contains(&len) {
                    return Some(len);
                }
            }
        }
    }
    None
}

fn extract_streamtyped_attr_value(slice: &[u8], key_name: &str) -> Option<String> {
    let expects_string = matches!(
        key_name,
        "__kIMLinkAttributeName"
            | "NSLink"
            | "NSLinkAttributeName"
            | "__kIMMentionConfirmedMention"
            | "__kIMMentionAttributeName"
            | "__kIMFileTransferGUIDAttributeName"
            | "__kIMDataDetectedAttributeName"
    );
    let mut i = 0usize;
    while i < slice.len() {
        // Stop at double-end-object boundary (`0x86 0x86`) when we already skipped past key's own `0x86`.
        if i >= 2 && slice.get(i..i + 2) == Some(&[0x86, 0x86]) {
            break;
        }
        if !expects_string {
            if let Some((num, _)) = try_read_typedstream_number(slice, i) {
                return Some(num);
            }
        }
        if matches!(slice[i], b'+' | 0x96) {
            if let Some((s, _)) = try_read_typedstream_string(slice, i) {
                if !is_known_attr_key(s)
                    && !matches!(
                        s,
                        "NSNumber"
                            | "NSValue"
                            | "NSString"
                            | "NSMutableString"
                            | "NSURL"
                            | "NSObject"
                            | "NSDictionary"
                    )
                {
                    return Some(s.to_owned());
                }
            }
        }
        if expects_string {
            if let Some((num, _)) = try_read_typedstream_number(slice, i) {
                return Some(num);
            }
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// NSKeyedArchiver NSAttributedString codec & unified attributedBody decoder
// ---------------------------------------------------------------------------

fn write_leb128_u64(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn read_leb128_u64(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut out = 0u64;
    for shift in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| IMessageError::Plist("NSAttributeInfo truncated varint".into()))?;
        *pos += 1;
        if shift == 9 && b > 1 {
            return Err(IMessageError::Plist("NSAttributeInfo varint overflow".into()));
        }
        out |= u64::from(b & 0x7f) << (shift * 7);
        if (b & 0x80) == 0 {
            return Ok(out);
        }
    }
    Err(IMessageError::Plist("NSAttributeInfo varint overflow".into()))
}

fn plist_attr_value_to_string(val: &plist::Value) -> Option<String> {
    match val {
        plist::Value::String(s) => (!s.is_empty()).then(|| s.clone()),
        plist::Value::Boolean(b) => Some(if *b { "1".into() } else { "0".into() }),
        plist::Value::Integer(i) => i
            .as_unsigned()
            .map(|u| u.to_string())
            .or_else(|| i.as_signed().map(|s| s.to_string())),
        plist::Value::Real(f) if f.is_finite() => Some(format!("{f}")),
        plist::Value::Dictionary(d) => d
            .get("NS.relative")
            .or_else(|| d.get("URL"))
            .or_else(|| d.get("NS.string"))
            .and_then(plist::Value::as_string)
            .map(str::to_owned),
        _ => None,
    }
}

/// Encode text and attribute runs as an Apple `NSKeyedArchiver`
/// `NSAttributedString` binary plist (`bplist00`), supporting bold, italic,
/// underline, strikethrough, inline `NSURL` links, mentions, text effects, and
/// arbitrary string/numeric attributes.
pub fn encode_nskeyed_attributed_string(
    text: &str,
    runs: &[StreamtypedAttributeRun],
) -> Vec<u8> {
    let mut b = NsKeyedArchiveBuilder::new();
    let str_uid = b.add_string(text);
    let total_utf16 = text.encode_utf16().count();

    let encode_dict = |b: &mut NsKeyedArchiveBuilder, attrs: &BTreeMap<String, String>| -> u64 {
        let mut entries = Vec::with_capacity(attrs.len());
        for (k, v) in attrs {
            let k_uid = b.add_string(k);
            let v_uid = if matches!(
                k.as_str(),
                "__kIMLinkAttributeName" | "NSLink" | "NSLinkAttributeName"
            ) {
                b.add_nsurl(v)
            } else if matches!(
                k.as_str(),
                "__kIMTextBoldAttributeName"
                    | "__kIMTextItalicAttributeName"
                    | "__kIMTextUnderlineAttributeName"
                    | "__kIMTextStrikethroughAttributeName"
                    | "__kIMTextEffectAttributeName"
                    | "__kIMMessagePartAttributeName"
            ) {
                if let Ok(n) = v.trim().parse::<u64>() {
                    b.add_value(BValue::UInt(n))
                } else if v.trim().eq_ignore_ascii_case("true") {
                    b.add_value(BValue::UInt(1))
                } else {
                    b.add_string(v)
                }
            } else {
                b.add_string(v)
            };
            entries.push((k_uid, v_uid));
        }
        b.add_nsdict(entries)
    };

    // Normalize runs into a full-coverage partition of [0, total_utf16).
    let mut normalized: Vec<(usize, BTreeMap<String, String>)> = Vec::new();
    if runs.is_empty() {
        normalized.push((total_utf16, BTreeMap::new()));
    } else {
        let mut sorted: Vec<&StreamtypedAttributeRun> = runs.iter().collect();
        sorted.sort_by_key(|r| r.location);
        let mut cursor = 0usize;
        for run in sorted {
            let start = run.location.min(total_utf16);
            if start > cursor {
                normalized.push((start - cursor, BTreeMap::new()));
                cursor = start;
            }
            let effective_start = start.max(cursor);
            let end = run.location.saturating_add(run.length).min(total_utf16);
            if end > effective_start {
                normalized.push((end - effective_start, run.attributes.clone()));
                cursor = end;
            }
        }
        if cursor < total_utf16 {
            normalized.push((total_utf16 - cursor, BTreeMap::new()));
        }
        if normalized.is_empty() {
            normalized.push((total_utf16, BTreeMap::new()));
        }
    }

    let cls = b.intern_class("NSAttributedString", &["NSObject"]);
    let mut fields = vec![("NSString".into(), BValue::Uid(str_uid))];

    if normalized.len() == 1 {
        let dict_uid = encode_dict(&mut b, &normalized[0].1);
        fields.push(("NSAttributes".into(), BValue::Uid(dict_uid)));
    } else {
        let mut dict_uids = Vec::with_capacity(normalized.len());
        let mut attr_info = Vec::new();
        for (idx, (len, attrs)) in normalized.iter().enumerate() {
            dict_uids.push(encode_dict(&mut b, attrs));
            write_leb128_u64(&mut attr_info, *len as u64);
            write_leb128_u64(&mut attr_info, idx as u64);
        }
        let arr_uid = b.add_nsarray(dict_uids);
        let info_uid = b.add_data(&attr_info);
        fields.push(("NSAttributes".into(), BValue::Uid(arr_uid)));
        fields.push(("NSAttributeInfo".into(), BValue::Uid(info_uid)));
    }

    let root = b.add_object(cls, fields);
    b.finish(root)
}

/// Decode an `NSKeyedArchiver` `NSAttributedString` (raw or gzipped `bplist00`
/// or XML plist) into a [`StreamtypedAttributedString`].
pub fn parse_nskeyed_attributed_string(data: &[u8]) -> Result<StreamtypedAttributedString> {
    if data.len() > MAX_STREAMTYPED_LEN {
        return Err(IMessageError::Plist(
            "NSAttributedString archive too large".into(),
        ));
    }
    let raw = if data.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        GzDecoder::new(data)
            .take((MAX_STREAMTYPED_LEN as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| IMessageError::Plist(format!("NSAttributedString gunzip: {e}")))?;
        if out.len() > MAX_STREAMTYPED_LEN {
            return Err(IMessageError::Plist(
                "NSAttributedString inflated archive too large".into(),
            ));
        }
        out
    } else {
        data.to_vec()
    };

    let expanded = expand_root(&raw)?;
    let d = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("NSAttributedString root is not a dictionary".into()))?;

    let text = d
        .get("NSString")
        .or_else(|| d.get("NS.string"))
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("NSAttributedString missing NSString".into()))?
        .to_owned();
    let total_utf16 = text.encode_utf16().count();

    let convert_dict = |ad: &plist::Dictionary| -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, v) in ad {
            if k == "$classname" {
                continue;
            }
            if let Some(sv) = plist_attr_value_to_string(v) {
                out.insert(k.clone(), sv);
            }
        }
        out
    };

    let mut runs = Vec::new();
    match d.get("NSAttributes") {
        Some(plist::Value::Dictionary(ad)) => {
            let attrs = convert_dict(ad);
            if !attrs.is_empty() {
                runs.push(StreamtypedAttributeRun {
                    location: 0,
                    length: total_utf16,
                    attributes: attrs,
                });
            }
        }
        Some(plist::Value::Array(arr)) => {
            if let Some(info) = d.get("NSAttributeInfo").and_then(plist::Value::as_data) {
                let mut pos = 0usize;
                let mut cursor = 0usize;
                let mut steps = 0usize;
                while pos < info.len() && cursor <= total_utf16 && steps < 4096 {
                    steps += 1;
                    let Ok(span_len) = read_leb128_u64(info, &mut pos) else {
                        break;
                    };
                    let Ok(attr_idx) = read_leb128_u64(info, &mut pos) else {
                        break;
                    };
                    let len = usize::try_from(span_len)
                        .unwrap_or(usize::MAX)
                        .min(total_utf16.saturating_sub(cursor));
                    let attrs = arr
                        .get(usize::try_from(attr_idx).unwrap_or(usize::MAX))
                        .and_then(plist::Value::as_dictionary)
                        .map(convert_dict)
                        .unwrap_or_default();
                    if len > 0 || !attrs.is_empty() {
                        runs.push(StreamtypedAttributeRun {
                            location: cursor,
                            length: len,
                            attributes: attrs,
                        });
                    }
                    cursor = cursor.saturating_add(len);
                    if span_len == 0 && cursor >= total_utf16 {
                        break;
                    }
                }
            } else if let Some(ad) = arr.first().and_then(plist::Value::as_dictionary) {
                let attrs = convert_dict(ad);
                if !attrs.is_empty() {
                    runs.push(StreamtypedAttributeRun {
                        location: 0,
                        length: total_utf16,
                        attributes: attrs,
                    });
                }
            }
        }
        _ => {}
    }

    Ok(StreamtypedAttributedString { text, runs })
}

/// Unified decoder for Apple iMessage `attributedBody` blobs: supports raw or
/// gzipped `streamtyped` (`NSArchiver`) and `NSKeyedArchiver` (`bplist00` / XML)
/// `NSAttributedString` payloads.
pub fn parse_attributed_body(data: &[u8]) -> Result<StreamtypedAttributedString> {
    if data.is_empty() {
        return Err(IMessageError::Plist("empty attributedBody blob".into()));
    }
    if data.len() > MAX_STREAMTYPED_LEN {
        return Err(IMessageError::Plist("attributedBody blob too large".into()));
    }
    let inflated: Vec<u8>;
    let slice = if data.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        GzDecoder::new(data)
            .take((MAX_STREAMTYPED_LEN as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| IMessageError::Plist(format!("attributedBody gunzip: {e}")))?;
        if out.len() > MAX_STREAMTYPED_LEN {
            return Err(IMessageError::Plist(
                "attributedBody inflated blob too large".into(),
            ));
        }
        inflated = out;
        inflated.as_slice()
    } else {
        data
    };

    if slice.starts_with(STREAMTYPED_MAGIC) {
        return parse_streamtyped_attributed_string(slice);
    }
    if slice.starts_with(b"bplist00") || slice.starts_with(b"<?xml") {
        return parse_nskeyed_attributed_string(slice);
    }
    parse_streamtyped_attributed_string(slice)
        .or_else(|_| parse_nskeyed_attributed_string(slice))
}

// ---------------------------------------------------------------------------
// Apple IES P-256 / P-384 encrypted blob codec (Octagon TLK shares)
// ---------------------------------------------------------------------------

/// `SecurityFoundation` `SFIESCiphertext` wire components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IesCiphertext {
    /// Ephemeral uncompressed SEC-1 EC public key (`0x04 || x || y`: 65B for P-256, 97B for P-384).
    pub ephemeral_public_key: Vec<u8>,
    /// AES-256-GCM ciphertext bytes (without trailing tag).
    pub ciphertext: Vec<u8>,
    /// 16-byte AES-GCM authentication tag (`SFAuthenticationCode`).
    pub auth_code: Vec<u8>,
}

fn ansi_x963_kdf_sha256(shared_secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(shared_secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter = counter.checked_add(1).expect("X9.63 counter overflow");
    }
    out.truncate(out_len);
    out
}

fn ansi_x963_kdf_sha384(shared_secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha384::new();
        h.update(shared_secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter = counter.checked_add(1).expect("X9.63 counter overflow");
    }
    out.truncate(out_len);
    out
}

fn ies_gcm_encrypt(key_and_iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key = &key_and_iv[..32];
    let iv = &key_and_iv[32..48];
    let cipher = AesGcm::<Aes256, U16>::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("IES GCM key: {e}")))?;
    let ct_with_tag = cipher
        .encrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(iv),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("IES GCM encrypt failed".into()))?;
    let split = ct_with_tag.len() - 16;
    Ok((ct_with_tag[..split].to_vec(), ct_with_tag[split..].to_vec()))
}

fn ies_gcm_decrypt(
    key_and_iv: &[u8],
    ciphertext: &[u8],
    auth_code: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if auth_code.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "IES auth_code must be 16 bytes (got {})",
            auth_code.len()
        )));
    }
    let key = &key_and_iv[..32];
    let iv = &key_and_iv[32..48];
    let cipher = AesGcm::<Aes256, U16>::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("IES GCM key: {e}")))?;
    let mut combined = Vec::with_capacity(ciphertext.len() + 16);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(auth_code);
    cipher
        .decrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(iv),
            Payload {
                msg: &combined,
                aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("IES GCM decrypt/authentication failed".into()))
}

/// Encrypt `plaintext` to a P-256 uncompressed SEC-1 public key (`65` bytes)
/// using Apple IES (P-256 ECDH + ANSI X9.63 SHA-256 + AES-256-GCM).
pub fn ies_encrypt_p256(
    peer_pub_uncompressed: &[u8],
    plaintext: &[u8],
    shared_info: &[u8],
) -> Result<IesCiphertext> {
    if peer_pub_uncompressed.len() != 65 || peer_pub_uncompressed[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-256 peer public key must be 65-byte uncompressed SEC-1".into(),
        ));
    }
    let peer_xy = (
        peer_pub_uncompressed[1..33].to_vec(),
        peer_pub_uncompressed[33..65].to_vec(),
    );
    let mut eph_sk = [0u8; 32];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut eph_sk);
        let d = BigUint::from_bytes_be(&eph_sk);
        if d > BigUint::from(0u32) && d < crate::p256::order() {
            break;
        }
    }
    let eph_pub = crate::p256::public_from_scalar(&eph_sk);
    let mut shared = crate::p256::ecdh_xy(&eph_sk, &peer_xy)?;
    eph_sk.zeroize();

    let mut kdf_info = Vec::with_capacity(eph_pub.len() + shared_info.len());
    kdf_info.extend_from_slice(&eph_pub);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha256(&shared, &kdf_info, 48);
    shared.zeroize();

    let (ciphertext, auth_code) = ies_gcm_encrypt(&derived, plaintext, shared_info)?;
    derived.zeroize();
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

/// Decrypt a P-256 [`IesCiphertext`] using a 32-byte P-256 private scalar.
pub fn ies_decrypt_p256(
    priv_scalar: &[u8],
    blob: &IesCiphertext,
    shared_info: &[u8],
) -> Result<Vec<u8>> {
    if blob.ephemeral_public_key.len() != 65 || blob.ephemeral_public_key[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-256 ephemeral key must be 65-byte uncompressed SEC-1".into(),
        ));
    }
    let eph_xy = (
        blob.ephemeral_public_key[1..33].to_vec(),
        blob.ephemeral_public_key[33..65].to_vec(),
    );
    let mut shared = crate::p256::ecdh_xy(priv_scalar, &eph_xy)?;
    let mut kdf_info = Vec::with_capacity(blob.ephemeral_public_key.len() + shared_info.len());
    kdf_info.extend_from_slice(&blob.ephemeral_public_key);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha256(&shared, &kdf_info, 48);
    shared.zeroize();

    let pt = ies_gcm_decrypt(&derived, &blob.ciphertext, &blob.auth_code, shared_info);
    derived.zeroize();
    pt
}

/// Encrypt `plaintext` to a P-384 uncompressed SEC-1 public key (`97` bytes)
/// using Apple IES (P-384 ECDH + ANSI X9.63 SHA-384 + AES-256-GCM).
pub fn ies_encrypt_p384(
    peer_pub_uncompressed: &[u8],
    plaintext: &[u8],
    shared_info: &[u8],
) -> Result<IesCiphertext> {
    if peer_pub_uncompressed.len() != 97 || peer_pub_uncompressed[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-384 peer public key must be 97-byte uncompressed SEC-1".into(),
        ));
    }
    let order384 = BigUint::parse_bytes(
        b"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        16,
    )
    .unwrap();
    let mut eph_sk = [0u8; 48];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut eph_sk);
        let d = BigUint::from_bytes_be(&eph_sk);
        if d > BigUint::from(0u32) && d < order384 {
            break;
        }
    }
    let eph_pub = crate::p384::public_from_scalar(&eph_sk);
    let mut shared = crate::p384::ecdh(&eph_sk, peer_pub_uncompressed)?;
    eph_sk.zeroize();

    let mut kdf_info = Vec::with_capacity(eph_pub.len() + shared_info.len());
    kdf_info.extend_from_slice(&eph_pub);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha384(&shared, &kdf_info, 48);
    shared.zeroize();

    let (ciphertext, auth_code) = ies_gcm_encrypt(&derived, plaintext, shared_info)?;
    derived.zeroize();
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

/// Decrypt a P-384 [`IesCiphertext`] using a 48-byte P-384 private scalar
/// (or a 145-byte Apple X9.63 private key blob).
pub fn ies_decrypt_p384(
    priv_key_or_scalar: &[u8],
    blob: &IesCiphertext,
    shared_info: &[u8],
) -> Result<Vec<u8>> {
    let mut scalar = crate::p384::priv_scalar_from_apple(priv_key_or_scalar)?;
    let mut shared = crate::p384::ecdh(&scalar, &blob.ephemeral_public_key)?;
    scalar.zeroize();

    let mut kdf_info = Vec::with_capacity(blob.ephemeral_public_key.len() + shared_info.len());
    kdf_info.extend_from_slice(&blob.ephemeral_public_key);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha384(&shared, &kdf_info, 48);
    shared.zeroize();

    let pt = ies_gcm_decrypt(&derived, &blob.ciphertext, &blob.auth_code, shared_info);
    derived.zeroize();
    pt
}

/// Encode an [`IesCiphertext`] as an `NSKeyedArchiver` `SFIESCiphertext` bplist
/// matching Apple's `SecurityFoundation` archive layout.
pub fn encode_ies_archive(ct: &IesCiphertext) -> Vec<u8> {
    let mut b = NsKeyedArchiveBuilder::new();
    let eph_data_uid = b.add_data(&ct.ephemeral_public_key);
    let ec_pub_cls = b.intern_class("_SFECPublicKey", &["_SFPublicKey", "_SFKey", "NSObject"]);
    let eph_pub_uid = b.add_object(
        ec_pub_cls,
        vec![("SFKeyData".into(), BValue::Uid(eph_data_uid))],
    );
    let ct_uid = b.add_data(&ct.ciphertext);
    let tag_uid = b.add_data(&ct.auth_code);
    let ies_cls = b.intern_class("_SFIESCiphertext", &["_SFCiphertext", "NSObject"]);
    let root = b.add_object(
        ies_cls,
        vec![
            ("SFEphemeralPublicKey".into(), BValue::Uid(eph_pub_uid)),
            ("SFCiphertext".into(), BValue::Uid(ct_uid)),
            ("SFAuthenticationCode".into(), BValue::Uid(tag_uid)),
        ],
    );
    b.finish(root)
}

/// Decode an `NSKeyedArchiver` `SFIESCiphertext` bplist into an [`IesCiphertext`].
pub fn parse_ies_archive(bplist: &[u8]) -> Result<IesCiphertext> {
    let expanded = expand_root(bplist)?;
    let d = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("SFIESCiphertext root not a dict".into()))?;
    let eph_pub = match d.get("SFEphemeralPublicKey") {
        Some(plist::Value::Data(b)) => b.clone(),
        Some(plist::Value::Dictionary(kd)) => kd
            .get("SFKeyData")
            .or_else(|| kd.get("data"))
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                IMessageError::Plist("SFEphemeralPublicKey missing SFKeyData".into())
            })?,
        _ => {
            return Err(IMessageError::Plist(
                "SFIESCiphertext missing SFEphemeralPublicKey".into(),
            ));
        }
    };
    let ciphertext = d
        .get("SFCiphertext")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| IMessageError::Plist("SFIESCiphertext missing SFCiphertext".into()))?;
    let auth_code = d
        .get("SFAuthenticationCode")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            IMessageError::Plist("SFIESCiphertext missing SFAuthenticationCode".into())
        })?;
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_archive_roundtrip_and_cycle_rejection() {
        let mut b = NsKeyedArchiveBuilder::new();
        let url_uid = b.add_nsurl("https://www.apple.com");
        let title_uid = b.add_string("Apple");
        let k_uid = b.add_string("k");
        let v_uid = b.add_string("v");
        let dict_uid = b.add_nsdict(vec![(k_uid, v_uid)]);
        let cls = b.intern_class("LPLinkMetadata", &["NSObject"]);
        let root = b.add_object(
            cls,
            vec![
                ("URL".into(), BValue::Uid(url_uid)),
                ("title".into(), BValue::Uid(title_uid)),
                ("extra".into(), BValue::Uid(dict_uid)),
            ],
        );
        let bytes = b.finish(root);

        let expanded = expand_root(&bytes).unwrap();
        let d = expanded.as_dictionary().unwrap();
        assert_eq!(d.get("$classname").and_then(plist::Value::as_string), Some("LPLinkMetadata"));
        assert_eq!(d.get("URL").and_then(plist::Value::as_string), Some("https://www.apple.com"));
        assert_eq!(d.get("title").and_then(plist::Value::as_string), Some("Apple"));
        assert_eq!(
            d.get("extra")
                .and_then(plist::Value::as_dictionary)
                .and_then(|m| m.get("k"))
                .and_then(plist::Value::as_string),
            Some("v")
        );

        // Craft a cyclic archive (UID 1 references UID 1) and verify rejection.
        let cyclic = write_bplist(&BValue::Dict(vec![
            ("$archiver".into(), BValue::str("NSKeyedArchiver")),
            (
                "$objects".into(),
                BValue::Array(vec![
                    BValue::str("$null"),
                    BValue::Dict(vec![("self".into(), BValue::Uid(1))]),
                ]),
            ),
            ("$top".into(), BValue::Dict(vec![("root".into(), BValue::Uid(1))])),
            ("$version".into(), BValue::UInt(100_000)),
        ]));
        assert!(expand_root(&cyclic).is_err());
    }

    #[test]
    fn streamtyped_roundtrip_short_and_long_with_runs() {
        let mut attrs = BTreeMap::new();
        attrs.insert("__kIMTextBoldAttributeName".into(), "1".into());
        let runs = vec![StreamtypedAttributeRun {
            location: 0,
            length: 5,
            attributes: attrs,
        }];
        let blob = encode_streamtyped_attributed_string("Hello world 🎉", &runs);
        let parsed = parse_streamtyped_attributed_string(&blob).unwrap();
        assert_eq!(parsed.text, "Hello world 🎉");
        assert_eq!(parsed.runs, runs);

        // Long string (> 127 bytes, exercises 0x81 u16le length prefix).
        let long_text = "A".repeat(300);
        let long_blob = encode_streamtyped_attributed_string(&long_text, &[]);
        let parsed_long = parse_streamtyped_attributed_string(&long_blob).unwrap();
        assert_eq!(parsed_long.text, long_text);
    }

    #[test]
    fn nskeyed_attributed_string_rich_spans_roundtrip_and_fallback() {
        // "Hi 🎉 visit https://example.com @Bob!"
        // UTF-16 offsets: "Hi " (3), "🎉" (2), " visit " (7), "https://example.com" (19), " " (1), "@Bob!" (5)
        let text = "Hi 🎉 visit https://example.com @Bob!";
        let mut r_bold_italic = BTreeMap::new();
        r_bold_italic.insert("__kIMTextBoldAttributeName".into(), "1".into());
        r_bold_italic.insert("__kIMTextItalicAttributeName".into(), "1".into());

        let mut r_underline_strike_fx = BTreeMap::new();
        r_underline_strike_fx.insert("__kIMTextUnderlineAttributeName".into(), "1".into());
        r_underline_strike_fx.insert("__kIMTextStrikethroughAttributeName".into(), "1".into());
        r_underline_strike_fx.insert("__kIMTextEffectAttributeName".into(), "5".into());

        let mut r_link = BTreeMap::new();
        r_link.insert("__kIMLinkAttributeName".into(), "https://example.com".into());

        let mut r_mention = BTreeMap::new();
        r_mention.insert(
            "__kIMMentionConfirmedMention".into(),
            "mailto:bob@example.com".into(),
        );

        let runs = vec![
            StreamtypedAttributeRun {
                location: 0,
                length: 5, // "Hi 🎉" (UTF-16 length 5)
                attributes: r_bold_italic,
            },
            StreamtypedAttributeRun {
                location: 6,
                length: 5, // "visit"
                attributes: r_underline_strike_fx,
            },
            StreamtypedAttributeRun {
                location: 12,
                length: 19, // "https://example.com"
                attributes: r_link,
            },
            StreamtypedAttributeRun {
                location: 32,
                length: 4, // "@Bob"
                attributes: r_mention,
            },
        ];

        let encoded = encode_nskeyed_attributed_string(text, &runs);
        let decoded = parse_attributed_body(&encoded).unwrap();
        assert_eq!(decoded.text, text);

        let spans = decoded.rich_spans();
        let bold_span = spans.iter().find(|s| s.bold).expect("bold span");
        assert!(bold_span.italic);
        assert_eq!(bold_span.text, "Hi 🎉");

        let fx_span = spans
            .iter()
            .find(|s| s.text_effect_id == Some(5))
            .expect("effect span");
        assert!(fx_span.underline);
        assert!(fx_span.strikethrough);
        assert_eq!(fx_span.text, "visit");

        let link_span = spans
            .iter()
            .find(|s| s.link.as_deref() == Some("https://example.com"))
            .expect("link span");
        assert_eq!(link_span.text, "https://example.com");

        let mention_span = spans
            .iter()
            .find(|s| s.mention_uri.as_deref() == Some("mailto:bob@example.com"))
            .expect("mention span");
        assert_eq!(mention_span.text, "@Bob");

        // Plain attributed string with no runs preserves a single fallback span (never blank).
        let plain = encode_nskeyed_attributed_string("Plain fallback", &[]);
        let decoded_plain = parse_attributed_body(&plain).unwrap();
        assert_eq!(decoded_plain.text, "Plain fallback");
        let plain_spans = decoded_plain.rich_spans();
        assert_eq!(plain_spans.len(), 1);
        assert_eq!(plain_spans[0].text, "Plain fallback");
    }

    #[test]
    fn apple_streamtyped_nsdictionary_runs_and_malformed_safety() {
        // Construct a realistic Apple NSArchiver streamtyped tail with NSMutableString + NSDictionary runs.
        let text = "Bold link";
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x0fNSMutableString\x01\x94\x84\x01+");
        blob.push(text.len() as u8);
        blob.extend_from_slice(text.as_bytes());
        blob.push(0x86); // end NSMutableString
        // Run 1: len = 4 ("Bold"), NSDictionary { __kIMTextBoldAttributeName: 1, __kIMTextEffectAttributeName: 3 }
        blob.extend_from_slice(b"\x84\x02iI\x04\x92\x84\x84\x84\x0cNSDictionary\x00\x94\x84\x01i\x02");
        blob.push(b'+');
        blob.push("__kIMTextBoldAttributeName".len() as u8);
        blob.extend_from_slice(b"__kIMTextBoldAttributeName");
        blob.extend_from_slice(b"\x86\x92\x84\x84\x84\x08NSNumber\x00\x84\x01i\x01\x86");
        blob.push(0x96);
        blob.push("__kIMTextEffectAttributeName".len() as u8);
        blob.extend_from_slice(b"__kIMTextEffectAttributeName");
        blob.extend_from_slice(b"\x86\x92\x84\x97\x84\x01i\x03\x86\x86");
        // Run 2: len = 5 (" link"), NSDictionary { __kIMLinkAttributeName: "https://example.org", __kIMFileTransferGUIDAttributeName: "at_0_11111111-2222-3333-4444-555555555555" }
        blob.extend_from_slice(b"\x92\x84\x02iI\x05\x92\x84\x84\x84\x0cNSDictionary\x00\x94\x84\x01i\x02");
        blob.push(b'+');
        blob.push("__kIMLinkAttributeName".len() as u8);
        blob.extend_from_slice(b"__kIMLinkAttributeName");
        blob.push(0x96);
        blob.push("https://example.org".len() as u8);
        blob.extend_from_slice(b"https://example.org");
        blob.push(0x86);
        blob.push(0x96);
        blob.push("__kIMFileTransferGUIDAttributeName".len() as u8);
        blob.extend_from_slice(b"__kIMFileTransferGUIDAttributeName");
        blob.push(0x96);
        blob.push("at_0_11111111-2222-3333-4444-555555555555".len() as u8);
        blob.extend_from_slice(b"at_0_11111111-2222-3333-4444-555555555555");
        blob.extend_from_slice(b"\x86\x86");

        let parsed = parse_attributed_body(&blob).unwrap();
        assert_eq!(parsed.text, "Bold link");
        assert_eq!(parsed.runs.len(), 2);
        let spans = parsed.rich_spans();
        assert!(spans[0].bold);
        assert_eq!(spans[0].text_effect_id, Some(3));
        assert_eq!(spans[0].text, "Bold");
        assert_eq!(spans[1].link.as_deref(), Some("https://example.org"));
        assert_eq!(
            spans[1].file_transfer_guid.as_deref(),
            Some("at_0_11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(spans[1].text, " link");
        assert_eq!(
            parsed.file_transfer_guids(),
            vec!["at_0_11111111-2222-3333-4444-555555555555".to_string()]
        );

        // Truncated / malformed inputs must fail or return cleanly with zero panics.
        for bad in [
            &b""[..],
            &b"\x04\x0bstreamtyped"[..],
            &b"\x04\x0bstreamtypedNSString\x01+\x81\xff"[..],
            &b"\x04\x0bstreamtypedNSString\x01+\x82\xff\xff\xff\xff"[..],
            &b"bplist00corrupt"[..],
            &[0x1f, 0x8b, 0x08, 0x00, 0xff],
        ] {
            assert!(parse_attributed_body(bad).is_err());
        }
    }

    #[test]
    fn ies_p256_and_p384_archive_roundtrip() {
        // P-256
        let sk256 = [0x33u8; 32];
        let pk256 = crate::p256::public_from_scalar(&sk256);
        let ct256 = ies_encrypt_p256(&pk256, b"tlk-secret-256", b"octagon-tlk").unwrap();
        let archived = encode_ies_archive(&ct256);
        let decoded = parse_ies_archive(&archived).unwrap();
        assert_eq!(decoded, ct256);
        assert_eq!(
            ies_decrypt_p256(&sk256, &decoded, b"octagon-tlk").unwrap(),
            b"tlk-secret-256"
        );
        assert!(ies_decrypt_p256(&sk256, &decoded, b"wrong-info").is_err());

        // P-384
        let sk384 = [0x44u8; 48];
        let pk384 = crate::p384::public_from_scalar(&sk384);
        let ct384 = ies_encrypt_p384(&pk384, b"tlk-secret-384", b"octagon-p384").unwrap();
        let archived384 = encode_ies_archive(&ct384);
        let decoded384 = parse_ies_archive(&archived384).unwrap();
        assert_eq!(
            ies_decrypt_p384(&sk384, &decoded384, b"octagon-p384").unwrap(),
            b"tlk-secret-384"
        );
    }

    #[test]
    fn multi_run_streamtyped_missing_first_length_does_not_collapse_second_run() {
        // Two segments: first has no explicit length hint, second has length 5.
        // Without the fix, run 0 consumed all remaining UTF-16 units and collapsed run 1 to length=0.
        let mut blob = Vec::new();
        blob.extend_from_slice(
            b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSMutableAttributedString\x00",
        );
        blob.extend_from_slice(b"NSString\x01+\x0bhello world");
        // Run 0 without length header (typedstream '+' + len + key + value)
        blob.extend_from_slice(b"NSDictionary\x00");
        let k1 = b"__kIMLinkAttributeName";
        blob.push(b'+');
        blob.push(k1.len() as u8);
        blob.extend_from_slice(k1);
        let v1 = b"https://a.example";
        blob.push(b'+');
        blob.push(v1.len() as u8);
        blob.extend_from_slice(v1);
        // Run 1 with explicit length = 5
        blob.extend_from_slice(b"\x84\x02iI\x05NSDictionary\x00");
        let k2 = b"__kIMLinkAttributeName";
        blob.push(b'+');
        blob.push(k2.len() as u8);
        blob.extend_from_slice(k2);
        let v2 = b"https://b.example";
        blob.push(b'+');
        blob.push(v2.len() as u8);
        blob.extend_from_slice(v2);

        let parsed = parse_streamtyped_attributed_string(&blob).unwrap();
        assert_eq!(parsed.text, "hello world");
        assert_eq!(parsed.runs.len(), 2);
        assert_eq!(parsed.runs[0].length, 0);
        assert_eq!(parsed.runs[1].length, 5);
    }
}
