//! Typed iOS 18–26 Ecosystem Balloon & Transcript Background Codecs
//! (`src/balloons.rs`).
//!
//! # Purpose
//!
//! Provides exact bundle ID constants (verified against macOS 26.5.2
//! `IMSharedUtilities.framework` and `iMessage.imservice`) plus typed encoders,
//! decoders, and classification for Apple's first-party iMessage balloon
//! extensions and iOS 26 transcript background commands:
//!
//! - **Check-In (`SafetyMonitor`)** (`BlastDoorSafetyMonitorGroupFields`)
//! - **Group Polls (iOS 26)**
//! - **Find My (`FMFBalloonProvider`)**
//! - **Handwriting (`HandwritingProvider`)** & **Digital Touch (`DigitalTouchBalloonProvider`)**
//! - **Collaboration / SharedWithYou**
//! - **Messages for Business / Apple Business Chat**
//! - **Ask-To-Buy / Screen Time (`com.apple.PeopleMessageService.AskToBuy`)**
//! - **Apple Cash (`PeerPaymentMessagesExtension`)** — parser & metadata view
//!   (note: executing real Apple Cash payments requires Apple Pay SEP).
//! - **Transcript Backgrounds (`BlastDoorTranscriptBackgroundCommand`)** — iOS 26
//!   per-chat background/wallpaper sync commands.

use crate::error::{IMessageError, Result};
use crate::message_ops::{
    build_balloon, AttachmentXml, BalloonPayload, ExtensionApp, UrlPreviewPayload,
};

/// Maximum embedded balloon preview image size accepted during fallback extraction (2 MiB).
const MAX_BALLOON_FALLBACK_IMAGE_BYTES: usize = 2 * 1024 * 1024;

/// Verified macOS 26.5.2 `IMSharedUtilities` balloon bundle identifiers.
pub const BALLOON_URL: &str = "com.apple.messages.URLBalloonProvider";
pub const BALLOON_HANDWRITING: &str = "com.apple.Handwriting.HandwritingProvider";
pub const BALLOON_DIGITAL_TOUCH: &str = "com.apple.DigitalTouchBalloonProvider";
pub const BALLOON_APPLE_CASH: &str = "com.apple.PassbookUIService.PeerPaymentMessagesExtension";
pub const BALLOON_FIND_MY: &str = "com.apple.messages.FMFBalloonProvider";
pub const BALLOON_PHOTOS: &str = "com.apple.messages.browser.photos";
pub const BALLOON_GAME_CENTER: &str =
    "com.apple.gamecenter.GameCenterUIService.GameCenterMessageExtension";
pub const BALLOON_ASK_TO_BUY: &str = "com.apple.PeopleMessageService.AskToBuy";
pub const BALLOON_BUSINESS_CHAT: &str =
    "com.apple.messages.MSMessageExtensionBalloonPlugin:0000000000:com.apple.icloud.apps.messages.business.extension";
pub const BALLOON_SAFETY_MONITOR: &str =
    "com.apple.messages.MSMessageExtensionBalloonPlugin:0000000000:com.apple.SafetyMonitorApp.SafetyMonitorMessages";
pub const BALLOON_POLLS: &str =
    "com.apple.messages.MSMessageExtensionBalloonPlugin:0000000000:com.apple.messages.PollsExtension";
pub const BALLOON_COLLABORATION: &str =
    "com.apple.messages.MSMessageExtensionBalloonPlugin:0000000000:com.apple.SharedWithYou.CollaborationExtension";
pub const BALLOON_PLUGIN_PREFIX: &str = "com.apple.messages.MSMessageExtensionBalloonPlugin:";
pub const BALLOON_STICKER_PREFIX: &str = "com.apple.messages.StickerBrowser";

/// Returns `true` when `bundle_id` identifies an iMessage app extension plugin.
pub fn is_plugin_bundle_id(bundle_id: &str) -> bool {
    bundle_id.starts_with(BALLOON_PLUGIN_PREFIX)
}

/// Returns `true` when `bundle_id` identifies a sticker/memoji balloon extension.
pub fn is_sticker_bundle_id(bundle_id: &str) -> bool {
    let lower = bundle_id.to_ascii_lowercase();
    bundle_id.starts_with(BALLOON_STICKER_PREFIX)
        || lower.contains("sticker")
        || lower.contains("animoji")
        || lower.contains("memoji")
}

/// Graceful fallback metadata extracted from any iMessage balloon (rich links,
/// audio/photo/sticker balloons, or third-party `MSMessageExtensionBalloonPlugin`
/// payloads), even when `bp` is absent, flat, or partially malformed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalloonFallbackMetadata {
    pub bundle_id: String,
    pub app_name: Option<String>,
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub summary: Option<String>,
    pub url: Option<String>,
    pub accessibility_label: Option<String>,
    pub image_data: Option<Vec<u8>>,
    pub attachments: Vec<AttachmentXml>,
    pub fallback_text: Option<String>,
}

/// Check-In (`SafetyMonitor`) balloon payload matching
/// `BlastDoorSafetyMonitorGroupFields` (`index`, `participantID`,
/// `receiverHandle`, `shareURL`, `sharingInvitationData`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckInPayload {
    pub index: u32,
    pub participant_id: String,
    pub receiver_handle: String,
    pub share_url: String,
    pub sharing_invitation_data: Vec<u8>,
    pub caption: String,
}

/// iOS 26 Group Poll balloon payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollOption {
    pub id: String,
    pub label: String,
    pub voters: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollPayload {
    pub poll_id: String,
    pub question: String,
    pub options: Vec<PollOption>,
    pub allow_multiple: bool,
}

/// Find My live location share balloon (`FMFBalloonProvider`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindMyLocationPayload {
    pub latitude_e6: i64,
    pub longitude_e6: i64,
    pub label: Option<String>,
    pub expires_at_s: Option<u64>,
    pub is_live: bool,
}

/// Collaboration / SharedWithYou balloon payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollaborationPayload {
    pub share_url: String,
    pub title: String,
    pub container_id: Option<String>,
    pub app_bundle_id: Option<String>,
}

/// Apple Business Chat / Messages for Business balloon payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusinessChatPayload {
    pub business_uri: String,
    pub intent_id: Option<String>,
    pub group_id: Option<String>,
    pub title: String,
}

/// Ask-To-Buy / Screen Time request balloon payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskToBuyPayload {
    pub request_id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub status: String,
}

/// Parsed Apple Cash (`PeerPaymentMessagesExtension`) balloon metadata.
/// Executing real settlement transfers requires Apple Pay Secure Element hardware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleCashMetadata {
    pub payment_id: Option<String>,
    pub amount: Option<String>,
    pub currency: Option<String>,
    pub memo: Option<String>,
}

/// Handwriting or Digital Touch stroke/canvas balloon payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawingBalloonPayload {
    pub is_digital_touch: bool,
    pub stroke_data: Vec<u8>,
    pub caption: String,
}

/// iOS 26 Transcript Background sync command (`BlastDoorTranscriptBackgroundCommand`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptBackgroundCommandType {
    Set = 1,
    Clear = 2,
    Request = 3,
}

impl TranscriptBackgroundCommandType {
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Set),
            2 => Some(Self::Clear),
            3 => Some(Self::Request),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptBackgroundCommand {
    pub command_type: TranscriptBackgroundCommandType,
    pub background_id: Option<String>,
    pub replication_source_id: Option<String>,
    pub participants: Vec<String>,
    pub group_id: Option<String>,
}

/// Classified first-party balloon decoded from an incoming [`BalloonPayload`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedBalloon {
    UrlPreview(UrlPreviewPayload),
    CheckIn(CheckInPayload),
    Poll(PollPayload),
    FindMy(FindMyLocationPayload),
    Collaboration(CollaborationPayload),
    BusinessChat(BusinessChatPayload),
    AskToBuy(AskToBuyPayload),
    AppleCash(AppleCashMetadata),
    Drawing(DrawingBalloonPayload),
    Unknown(BalloonPayload),
}

fn encode_bp_dict(entries: Vec<(String, crate::messages::BValue)>) -> Result<Vec<u8>> {
    let raw = crate::messages::write_bplist(&crate::messages::BValue::Dict(entries));
    crate::messages::gzip_compress(&raw)
}

fn decode_bp_dict(balloon: &BalloonPayload) -> Result<plist::Dictionary> {
    let bp = balloon
        .balloon_part
        .as_deref()
        .ok_or_else(|| IMessageError::Plist("balloon missing bp data".into()))?;
    let raw = if bp.starts_with(&[0x1f, 0x8b]) {
        crate::messages::gzip_decompress(bp)?
    } else {
        bp.to_vec()
    };
    let val = if let Ok(expanded) = crate::nsarchive::expand_root(&raw) {
        expanded
    } else {
        plist::from_bytes(&raw)
            .map_err(|e| IMessageError::Plist(format!("balloon bp plist: {e}")))?
    };
    val.into_dictionary()
        .ok_or_else(|| IMessageError::Plist("balloon bp root not a dict".into()))
}

fn wrap_balloon(
    bundle_id: &str,
    app_name: &str,
    text: &str,
    bp: Vec<u8>,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    build_balloon(&BalloonPayload {
        app: ExtensionApp {
            name: app_name.to_owned(),
            adam_id: None,
            bundle_id: bundle_id.to_owned(),
        },
        text: text.to_owned(),
        xml: None,
        participants,
        sender_guid: group_id,
        group_name: None,
        balloon_part: Some(bp),
    })
}

pub fn build_check_in_balloon(
    payload: &CheckInPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let bp = encode_bp_dict(vec![
        ("index".into(), BValue::UInt(payload.index as u64)),
        ("participantID".into(), BValue::str(&payload.participant_id)),
        ("receiverHandle".into(), BValue::str(&payload.receiver_handle)),
        ("shareURL".into(), BValue::str(&payload.share_url)),
        (
            "sharingInvitationData".into(),
            BValue::data(&payload.sharing_invitation_data),
        ),
    ])?;
    wrap_balloon(
        BALLOON_SAFETY_MONITOR,
        "Check In",
        &payload.caption,
        bp,
        participants,
        group_id,
    )
}

pub fn build_poll_balloon(
    payload: &PollPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let opts = payload
        .options
        .iter()
        .map(|o| {
            BValue::Dict(vec![
                ("id".into(), BValue::str(&o.id)),
                ("label".into(), BValue::str(&o.label)),
                (
                    "voters".into(),
                    BValue::Array(o.voters.iter().map(|v| BValue::str(v)).collect()),
                ),
            ])
        })
        .collect();
    let bp = encode_bp_dict(vec![
        ("pollID".into(), BValue::str(&payload.poll_id)),
        ("question".into(), BValue::str(&payload.question)),
        ("options".into(), BValue::Array(opts)),
        ("allowMultiple".into(), BValue::Bool(payload.allow_multiple)),
    ])?;
    wrap_balloon(
        BALLOON_POLLS,
        "Polls",
        &payload.question,
        bp,
        participants,
        group_id,
    )
}

pub fn build_find_my_balloon(
    payload: &FindMyLocationPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let mut entries = vec![
        ("latE6".into(), BValue::Int(payload.latitude_e6)),
        ("lonE6".into(), BValue::Int(payload.longitude_e6)),
        ("live".into(), BValue::Bool(payload.is_live)),
    ];
    if let Some(lbl) = &payload.label {
        entries.push(("label".into(), BValue::str(lbl)));
    }
    if let Some(exp) = payload.expires_at_s {
        entries.push(("expires".into(), BValue::UInt(exp)));
    }
    let bp = encode_bp_dict(entries)?;
    wrap_balloon(
        BALLOON_FIND_MY,
        "Find My",
        payload.label.as_deref().unwrap_or("Shared Location"),
        bp,
        participants,
        group_id,
    )
}

pub fn build_collaboration_balloon(
    payload: &CollaborationPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let mut entries = vec![
        ("shareURL".into(), BValue::str(&payload.share_url)),
        ("title".into(), BValue::str(&payload.title)),
    ];
    if let Some(cid) = &payload.container_id {
        entries.push(("containerID".into(), BValue::str(cid)));
    }
    if let Some(bid) = &payload.app_bundle_id {
        entries.push(("appBundleID".into(), BValue::str(bid)));
    }
    let bp = encode_bp_dict(entries)?;
    wrap_balloon(
        BALLOON_COLLABORATION,
        "Collaboration",
        &payload.title,
        bp,
        participants,
        group_id,
    )
}

pub fn build_business_chat_balloon(
    payload: &BusinessChatPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let mut entries = vec![
        ("bizURI".into(), BValue::str(&payload.business_uri)),
        ("title".into(), BValue::str(&payload.title)),
    ];
    if let Some(intent) = &payload.intent_id {
        entries.push(("intentID".into(), BValue::str(intent)));
    }
    if let Some(gid) = &payload.group_id {
        entries.push(("groupID".into(), BValue::str(gid)));
    }
    let bp = encode_bp_dict(entries)?;
    wrap_balloon(
        BALLOON_BUSINESS_CHAT,
        "Business Chat",
        &payload.title,
        bp,
        participants,
        group_id,
    )
}

pub fn build_ask_to_buy_balloon(
    payload: &AskToBuyPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let mut entries = vec![
        ("requestID".into(), BValue::str(&payload.request_id)),
        ("title".into(), BValue::str(&payload.title)),
        ("status".into(), BValue::str(&payload.status)),
    ];
    if let Some(sub) = &payload.subtitle {
        entries.push(("subtitle".into(), BValue::str(sub)));
    }
    let bp = encode_bp_dict(entries)?;
    wrap_balloon(
        BALLOON_ASK_TO_BUY,
        "Ask to Buy",
        &payload.title,
        bp,
        participants,
        group_id,
    )
}

pub fn build_drawing_balloon(
    payload: &DrawingBalloonPayload,
    participants: Vec<String>,
    group_id: Option<String>,
) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let bp = encode_bp_dict(vec![("strokes".into(), BValue::data(&payload.stroke_data))])?;
    let (bid, name) = if payload.is_digital_touch {
        (BALLOON_DIGITAL_TOUCH, "Digital Touch")
    } else {
        (BALLOON_HANDWRITING, "Handwriting")
    };
    wrap_balloon(bid, name, &payload.caption, bp, participants, group_id)
}

pub fn build_transcript_background_command(cmd: &TranscriptBackgroundCommand) -> Result<Vec<u8>> {
    use crate::messages::BValue;
    let mut entries = vec![
        ("type".into(), BValue::UInt(cmd.command_type as u64)),
        (
            "p".into(),
            BValue::Array(cmd.participants.iter().map(|p| BValue::str(p)).collect()),
        ),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(bg) = &cmd.background_id {
        entries.push(("bg".into(), BValue::str(bg)));
    }
    if let Some(rep) = &cmd.replication_source_id {
        entries.push(("rSID".into(), BValue::str(rep)));
    }
    if let Some(gid) = &cmd.group_id {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    Ok(crate::messages::write_bplist(&BValue::Dict(entries)))
}

pub fn parse_transcript_background_command(bytes: &[u8]) -> Result<TranscriptBackgroundCommand> {
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        crate::messages::gzip_decompress(bytes)?
    } else {
        bytes.to_vec()
    };
    let v: plist::Value = plist::from_bytes(&raw)
        .map_err(|e| IMessageError::Plist(format!("transcript background: {e}")))?;
    let d = v
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("transcript background not a dict".into()))?;
    let t = d
        .get("type")
        .and_then(plist::Value::as_unsigned_integer)
        .and_then(TranscriptBackgroundCommandType::from_u64)
        .ok_or_else(|| IMessageError::Plist("transcript background missing type".into()))?;
    let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).map(str::to_owned);
    let participants = d
        .get("p")
        .and_then(plist::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(plist::Value::as_string)
                .take(crate::messages::MAX_MESSAGE_PARTICIPANTS)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(TranscriptBackgroundCommand {
        command_type: t,
        background_id: get_s("bg"),
        replication_source_id: get_s("rSID"),
        participants,
        group_id: get_s("gid"),
    })
}

fn extract_first_http_url(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';'));
        if cleaned.starts_with("https://") || cleaned.starts_with("http://") {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn clean_balloon_text(text: &str) -> Option<String> {
    let stripped = text.replace('\u{fffc}', "");
    let trimmed = stripped.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn find_nested_string(val: &plist::Value, keys: &[&str], depth: usize) -> Option<String> {
    if depth > 6 {
        return None;
    }
    match val {
        plist::Value::Dictionary(d) => {
            for k in keys {
                if let Some(v) = d.get(*k) {
                    if let Some(s) = v.as_string().map(str::trim).filter(|s| !s.is_empty()) {
                        return Some(s.to_owned());
                    }
                    if let Some(sub_d) = v.as_dictionary() {
                        if let Some(rel) = sub_d
                            .get("NS.relative")
                            .or_else(|| sub_d.get("URL"))
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            return Some(rel.to_owned());
                        }
                    }
                }
            }
            for v in d.values() {
                if matches!(v, plist::Value::Dictionary(_) | plist::Value::Array(_)) {
                    if let Some(found) = find_nested_string(v, keys, depth + 1) {
                        return Some(found);
                    }
                }
            }
            None
        }
        plist::Value::Array(arr) => {
            for item in arr.iter().take(32) {
                if let Some(found) = find_nested_string(item, keys, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_nested_image_bytes(val: &plist::Value, depth: usize) -> Option<Vec<u8>> {
    find_nested_image_bytes_inner(val, false, depth)
}

fn find_nested_image_bytes_inner(
    val: &plist::Value,
    in_image_field: bool,
    depth: usize,
) -> Option<Vec<u8>> {
    if depth > 6 {
        return None;
    }
    match val {
        plist::Value::Data(b) => {
            if in_image_field && !b.is_empty() && b.len() <= MAX_BALLOON_FALLBACK_IMAGE_BYTES {
                return Some(b.clone());
            }
            None
        }
        plist::Value::Array(arr) => {
            for item in arr.iter().take(16) {
                if let Some(b) = find_nested_image_bytes_inner(item, in_image_field, depth + 1) {
                    return Some(b);
                }
            }
            None
        }
        plist::Value::Dictionary(d) => {
            const IMAGE_KEYS: &[&str] = &[
                "image",
                "alternateImages",
                "imageMetadata",
                "icon",
                "icons",
                "iconMetadata",
                "artwork",
                "imageData",
                "mediaData",
            ];
            const DATA_KEYS: &[&str] = &["data", "NS.data", "_data", "imageData", "mediaData"];

            for k in IMAGE_KEYS {
                if let Some(sub) = d.get(*k) {
                    if let Some(b) = find_nested_image_bytes_inner(sub, true, depth + 1) {
                        return Some(b);
                    }
                }
            }
            if in_image_field {
                for k in DATA_KEYS {
                    if let Some(sub) = d.get(*k) {
                        if let Some(b) = find_nested_image_bytes_inner(sub, true, depth + 1) {
                            return Some(b);
                        }
                    }
                }
            }
            for (k, sub) in d {
                if IMAGE_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if matches!(sub, plist::Value::Dictionary(_) | plist::Value::Array(_)) {
                    if let Some(b) =
                        find_nested_image_bytes_inner(sub, in_image_field, depth + 1)
                    {
                        return Some(b);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Decode a `com.apple.messages.URLBalloonProvider` (`LPLinkMetadata`) balloon
/// with graceful fallback so missing, non-keyed, or partially malformed `bp`
/// payloads never fail or render blank.
pub fn parse_url_preview_with_fallback(balloon: &BalloonPayload) -> UrlPreviewPayload {
    let bp_dict = decode_bp_dict(balloon).ok();
    let bp_val = bp_dict.as_ref().map(|d| plist::Value::Dictionary(d.clone()));

    if let Ok(mut parsed) = crate::message_ops::parse_url_preview(balloon) {
        if parsed.url.trim().is_empty() {
            parsed.url = extract_first_http_url(&balloon.text)
                .or_else(|| clean_balloon_text(&balloon.text))
                .unwrap_or_default();
        }
        if let Some(ref val) = bp_val {
            if parsed.title.is_none() {
                parsed.title = find_nested_string(val, &["title", "name", "caption"], 0);
            }
            if parsed.summary.is_none() {
                parsed.summary =
                    find_nested_string(val, &["summary", "description", "subtitle"], 0);
            }
            if parsed.site_name.is_none() {
                parsed.site_name = find_nested_string(val, &["siteName", "site_name"], 0);
            }
            if parsed.image_data.is_none() {
                parsed.image_data = find_nested_image_bytes(val, 0);
            }
        }
        return parsed;
    }

    let url = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["URL", "originalURL", "url", "shareURL"], 0))
        .or_else(|| extract_first_http_url(&balloon.text))
        .or_else(|| clean_balloon_text(&balloon.text))
        .unwrap_or_default();
    let original_url = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["originalURL", "URL", "url"], 0));
    let title = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["title", "name", "caption"], 0));
    let summary = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["summary", "description", "subtitle"], 0));
    let site_name = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["siteName", "site_name"], 0));
    let image_data = bp_val.as_ref().and_then(|v| find_nested_image_bytes(v, 0));

    UrlPreviewPayload {
        url,
        original_url,
        title,
        summary,
        site_name,
        image_data,
        participants: balloon.participants.clone(),
        group_id: balloon.sender_guid.clone(),
        group_name: balloon.group_name.clone(),
    }
}

/// Extract graceful fallback metadata from any iMessage balloon (rich links,
/// photo/audio/sticker balloons, or third-party `MSMessageExtensionBalloonPlugin`
/// extensions). Never fails or panics on missing or malformed `bp` data.
pub fn extract_balloon_fallback_metadata(balloon: &BalloonPayload) -> BalloonFallbackMetadata {
    let bp_val = decode_bp_dict(balloon).ok().map(plist::Value::Dictionary);
    let attachments = balloon.attachments();
    let app_name = (!balloon.app.name.trim().is_empty()).then(|| balloon.app.name.trim().to_owned());
    let text_fallback = clean_balloon_text(&balloon.text);

    let title = bp_val.as_ref().and_then(|v| {
        find_nested_string(
            v,
            &["title", "caption", "imageTitle", "question", "name"],
            0,
        )
    });
    let subtitle = bp_val.as_ref().and_then(|v| {
        find_nested_string(
            v,
            &[
                "subtitle",
                "subcaption",
                "secondarySubcaption",
                "imageSubtitle",
                "trailingCaption",
                "siteName",
            ],
            0,
        )
    });
    let summary = bp_val.as_ref().and_then(|v| {
        find_nested_string(
            v,
            &[
                "summaryText",
                "summary",
                "tertiarySubcaption",
                "trailingSubcaption",
                "description",
                "memo",
            ],
            0,
        )
    });
    let url = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["URL", "url", "originalURL", "shareURL"], 0))
        .or_else(|| extract_first_http_url(&balloon.text));
    let accessibility_label = bp_val
        .as_ref()
        .and_then(|v| find_nested_string(v, &["accessibilityLabel", "accessibility_label"], 0))
        .or_else(|| {
            attachments
                .iter()
                .find_map(|a| a.audio_transcription.clone())
        });
    let image_data = bp_val.as_ref().and_then(|v| find_nested_image_bytes(v, 0));

    let fallback_text = text_fallback
        .or_else(|| title.clone())
        .or_else(|| summary.clone())
        .or_else(|| subtitle.clone())
        .or_else(|| url.clone())
        .or_else(|| accessibility_label.clone())
        .or_else(|| {
            attachments
                .first()
                .map(|a| a.name.clone())
                .filter(|n| !n.is_empty())
        })
        .or_else(|| app_name.clone());

    BalloonFallbackMetadata {
        bundle_id: balloon.app.bundle_id.clone(),
        app_name,
        title,
        subtitle,
        summary,
        url,
        accessibility_label,
        image_data,
        attachments,
        fallback_text,
    }
}

/// Classify an incoming [`BalloonPayload`] without ever returning an error;
/// malformed or missing `bp` data falls back cleanly to [`ParsedBalloon::Unknown`]
/// (or text-based [`ParsedBalloon::UrlPreview`] for URL balloons).
pub fn classify_balloon_graceful(balloon: &BalloonPayload) -> ParsedBalloon {
    classify_balloon(balloon).unwrap_or_else(|_| ParsedBalloon::Unknown(balloon.clone()))
}

/// Classify and decode an incoming [`BalloonPayload`] into its typed variant.
///
/// Degrades gracefully on missing or malformed `bp` payloads for URL previews
/// and first-party balloons so messages never fail to decode or render blank.
pub fn classify_balloon(balloon: &BalloonPayload) -> Result<ParsedBalloon> {
    match balloon.app.bundle_id.as_str() {
        BALLOON_URL => Ok(ParsedBalloon::UrlPreview(parse_url_preview_with_fallback(
            balloon,
        ))),
        BALLOON_SAFETY_MONITOR => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).unwrap_or_default().to_owned();
            Ok(ParsedBalloon::CheckIn(CheckInPayload {
                index: d.get("index").and_then(plist::Value::as_unsigned_integer).unwrap_or(0) as u32,
                participant_id: get_s("participantID"),
                receiver_handle: get_s("receiverHandle"),
                share_url: get_s("shareURL"),
                sharing_invitation_data: d
                    .get("sharingInvitationData")
                    .and_then(plist::Value::as_data)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
                caption: balloon.text.clone(),
            }))
        }
        BALLOON_POLLS => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            let options = d
                .get("options")
                .and_then(plist::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(plist::Value::as_dictionary)
                        .map(|od| PollOption {
                            id: od.get("id").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                            label: od.get("label").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                            voters: od
                                .get("voters")
                                .and_then(plist::Value::as_array)
                                .map(|va| va.iter().filter_map(plist::Value::as_string).map(str::to_owned).collect())
                                .unwrap_or_default(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(ParsedBalloon::Poll(PollPayload {
                poll_id: d.get("pollID").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                question: d
                    .get("question")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned)
                    .unwrap_or_else(|| balloon.text.clone()),
                options,
                allow_multiple: d.get("allowMultiple").and_then(plist::Value::as_boolean).unwrap_or(false),
            }))
        }
        BALLOON_FIND_MY => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            Ok(ParsedBalloon::FindMy(FindMyLocationPayload {
                latitude_e6: d.get("latE6").and_then(plist::Value::as_signed_integer).unwrap_or(0),
                longitude_e6: d.get("lonE6").and_then(plist::Value::as_signed_integer).unwrap_or(0),
                label: d.get("label").and_then(plist::Value::as_string).map(str::to_owned),
                expires_at_s: d.get("expires").and_then(plist::Value::as_unsigned_integer),
                is_live: d.get("live").and_then(plist::Value::as_boolean).unwrap_or(false),
            }))
        }
        BALLOON_COLLABORATION => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            Ok(ParsedBalloon::Collaboration(CollaborationPayload {
                share_url: d.get("shareURL").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                title: d
                    .get("title")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned)
                    .unwrap_or_else(|| balloon.text.clone()),
                container_id: d.get("containerID").and_then(plist::Value::as_string).map(str::to_owned),
                app_bundle_id: d.get("appBundleID").and_then(plist::Value::as_string).map(str::to_owned),
            }))
        }
        BALLOON_BUSINESS_CHAT => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            Ok(ParsedBalloon::BusinessChat(BusinessChatPayload {
                business_uri: d.get("bizURI").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                intent_id: d.get("intentID").and_then(plist::Value::as_string).map(str::to_owned),
                group_id: d.get("groupID").and_then(plist::Value::as_string).map(str::to_owned),
                title: d
                    .get("title")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned)
                    .unwrap_or_else(|| balloon.text.clone()),
            }))
        }
        BALLOON_ASK_TO_BUY => {
            let Ok(d) = decode_bp_dict(balloon) else {
                return Ok(ParsedBalloon::Unknown(balloon.clone()));
            };
            Ok(ParsedBalloon::AskToBuy(AskToBuyPayload {
                request_id: d.get("requestID").and_then(plist::Value::as_string).unwrap_or_default().to_owned(),
                title: d
                    .get("title")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned)
                    .unwrap_or_else(|| balloon.text.clone()),
                subtitle: d.get("subtitle").and_then(plist::Value::as_string).map(str::to_owned),
                status: d.get("status").and_then(plist::Value::as_string).unwrap_or("pending").to_owned(),
            }))
        }
        BALLOON_APPLE_CASH => {
            let d = decode_bp_dict(balloon).unwrap_or_default();
            let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).map(str::to_owned);
            Ok(ParsedBalloon::AppleCash(AppleCashMetadata {
                payment_id: get_s("paymentIdentifier").or_else(|| get_s("id")),
                amount: get_s("amount"),
                currency: get_s("currency"),
                memo: get_s("memo").or_else(|| (!balloon.text.is_empty()).then(|| balloon.text.clone())),
            }))
        }
        BALLOON_HANDWRITING | BALLOON_DIGITAL_TOUCH => {
            let d = decode_bp_dict(balloon).unwrap_or_default();
            Ok(ParsedBalloon::Drawing(DrawingBalloonPayload {
                is_digital_touch: balloon.app.bundle_id == BALLOON_DIGITAL_TOUCH,
                stroke_data: d
                    .get("strokes")
                    .and_then(plist::Value::as_data)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
                caption: balloon.text.clone(),
            }))
        }
        _ => Ok(ParsedBalloon::Unknown(balloon.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_ops::parse_balloon;

    #[test]
    fn ecosystem_balloons_and_transcript_background_roundtrip() {
        let p = vec!["mailto:a@example.com".into()];
        let g = Some("GRP-1".into());

        let ci = CheckInPayload {
            index: 1,
            participant_id: "PART-1".into(),
            receiver_handle: "mailto:a@example.com".into(),
            share_url: "https://www.icloud.com/checkin/abc".into(),
            sharing_invitation_data: vec![1, 2, 3, 4],
            caption: "Started Check In".into(),
        };
        let wire = build_check_in_balloon(&ci, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::CheckIn(ci));

        let poll = PollPayload {
            poll_id: "POLL-1".into(),
            question: "Lunch?".into(),
            options: vec![
                PollOption { id: "1".into(), label: "Ramen".into(), voters: vec!["mailto:a@example.com".into()] },
                PollOption { id: "2".into(), label: "Sushi".into(), voters: vec![] },
            ],
            allow_multiple: false,
        };
        let wire = build_poll_balloon(&poll, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::Poll(poll));

        let fmf = FindMyLocationPayload {
            latitude_e6: 37_334_600,
            longitude_e6: -122_009_000,
            label: Some("Apple Park".into()),
            expires_at_s: Some(1_760_000_000),
            is_live: true,
        };
        let wire = build_find_my_balloon(&fmf, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::FindMy(fmf));

        let collab = CollaborationPayload {
            share_url: "https://www.icloud.com/notes/xyz".into(),
            title: "Project Plan".into(),
            container_id: Some("com.apple.notes".into()),
            app_bundle_id: Some("com.apple.mobilenotes".into()),
        };
        let wire = build_collaboration_balloon(&collab, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::Collaboration(collab));

        let biz = BusinessChatPayload {
            business_uri: "urn:biz:12345".into(),
            intent_id: Some("support".into()),
            group_id: Some("billing".into()),
            title: "Support".into(),
        };
        let wire = build_business_chat_balloon(&biz, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::BusinessChat(biz));

        let ask = AskToBuyPayload {
            request_id: "REQ-9".into(),
            title: "Minecraft".into(),
            subtitle: Some("$6.99".into()),
            status: "pending".into(),
        };
        let wire = build_ask_to_buy_balloon(&ask, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::AskToBuy(ask));

        let draw = DrawingBalloonPayload {
            is_digital_touch: true,
            stroke_data: vec![0xAA, 0xBB, 0xCC],
            caption: "Sketch".into(),
        };
        let wire = build_drawing_balloon(&draw, p.clone(), g.clone()).unwrap();
        assert_eq!(classify_balloon(&parse_balloon(&wire).unwrap()).unwrap(), ParsedBalloon::Drawing(draw));

        let bg = TranscriptBackgroundCommand {
            command_type: TranscriptBackgroundCommandType::Set,
            background_id: Some("com.apple.messages.bg.aurora".into()),
            replication_source_id: Some("SRC-1".into()),
            participants: p,
            group_id: g,
        };
        let bg_wire = build_transcript_background_command(&bg).unwrap();
        assert_eq!(parse_transcript_background_command(&bg_wire).unwrap(), bg);
    }

    #[test]
    fn url_preview_plugin_sticker_and_malformed_balloon_fallbacks() {
        use crate::message_ops::{build_url_preview, render_attachment_xml};

        // 1. Standard URLBalloonProvider LPLinkMetadata roundtrip
        let preview = UrlPreviewPayload {
            url: "https://example.com/article".into(),
            original_url: Some("https://ex.co/1".into()),
            title: Some("Example Article".into()),
            summary: Some("A short summary".into()),
            site_name: Some("Example".into()),
            image_data: Some(b"\x89PNG\r\n\x1a\nimg".to_vec()),
            participants: vec!["mailto:a@example.com".into()],
            group_id: None,
            group_name: None,
        };
        let wire = build_url_preview(&preview).unwrap();
        let parsed = classify_balloon(&parse_balloon(&wire).unwrap()).unwrap();
        assert_eq!(parsed, ParsedBalloon::UrlPreview(preview));

        // 2. Malformed / missing bp on URLBalloonProvider falls back to text URL without error
        let broken_url_balloon = BalloonPayload {
            app: ExtensionApp {
                name: "URL".into(),
                adam_id: None,
                bundle_id: BALLOON_URL.into(),
            },
            text: "Check out https://rust-lang.org/learn today".into(),
            xml: None,
            participants: vec![],
            sender_guid: None,
            group_name: None,
            balloon_part: Some(b"not-a-valid-bplist".to_vec()),
        };
        let ParsedBalloon::UrlPreview(fallback_url) =
            classify_balloon(&broken_url_balloon).unwrap()
        else {
            panic!("expected UrlPreview fallback");
        };
        assert_eq!(fallback_url.url, "https://rust-lang.org/learn");

        // 3. Third-party MSMessageExtensionBalloonPlugin fallback metadata extraction
        let mut b = crate::nsarchive::NsKeyedArchiveBuilder::new();
        let cap = b.add_string("Flight UA 42");
        let sub = b.add_string("SFO -> NRT");
        let sum = b.add_string("On time");
        let url_uid = b.add_nsurl("https://flights.example.com/ua42");
        let img = b.add_data(b"\x89PNG\r\n\x1a\nthumb");
        let layout_cls = b.intern_class("MSMessageTemplateLayout", &["MSMessageLayout", "NSObject"]);
        let layout_uid = b.add_object(
            layout_cls,
            vec![
                ("caption".into(), crate::messages::BValue::Uid(cap)),
                ("subcaption".into(), crate::messages::BValue::Uid(sub)),
                ("image".into(), crate::messages::BValue::Uid(img)),
            ],
        );
        let msg_cls = b.intern_class("MSMessage", &["NSObject"]);
        let root = b.add_object(
            msg_cls,
            vec![
                ("layout".into(), crate::messages::BValue::Uid(layout_uid)),
                ("summaryText".into(), crate::messages::BValue::Uid(sum)),
                ("URL".into(), crate::messages::BValue::Uid(url_uid)),
            ],
        );
        let plugin_bp = crate::messages::gzip_compress(&b.finish(root)).unwrap();
        let plugin_balloon = BalloonPayload {
            app: ExtensionApp {
                name: "FlightTracker".into(),
                adam_id: Some(123456),
                bundle_id: format!("{BALLOON_PLUGIN_PREFIX}ABCDE12345:com.example.flights"),
            },
            text: "\u{fffc}".into(),
            xml: None,
            participants: vec![],
            sender_guid: None,
            group_name: None,
            balloon_part: Some(plugin_bp),
        };
        assert!(is_plugin_bundle_id(&plugin_balloon.app.bundle_id));
        let meta = extract_balloon_fallback_metadata(&plugin_balloon);
        assert_eq!(meta.app_name.as_deref(), Some("FlightTracker"));
        assert_eq!(meta.title.as_deref(), Some("Flight UA 42"));
        assert_eq!(meta.subtitle.as_deref(), Some("SFO -> NRT"));
        assert_eq!(meta.summary.as_deref(), Some("On time"));
        assert_eq!(meta.url.as_deref(), Some("https://flights.example.com/ua42"));
        assert_eq!(meta.image_data.as_deref(), Some(&b"\x89PNG\r\n\x1a\nthumb"[..]));
        assert_eq!(meta.fallback_text.as_deref(), Some("Flight UA 42"));

        // 4. Sticker/Audio balloon with XML <FILE .../> attachment and missing bp
        let mut att = AttachmentXml::audio_message(
            "https://cvws.icloud-content.com/voice".into(),
            "OWNER".into(),
            vec![0x81; 21],
            [0x22; 32],
            4096,
        );
        att.audio_transcription = Some("See you at five".into());
        let sticker_balloon = BalloonPayload {
            app: ExtensionApp {
                name: "Stickers".into(),
                adam_id: None,
                bundle_id: format!("{BALLOON_STICKER_PREFIX}:com.apple.StickerKit"),
            },
            text: "\u{fffc}".into(),
            xml: Some(render_attachment_xml(&[att], None)),
            participants: vec![],
            sender_guid: None,
            group_name: None,
            balloon_part: None,
        };
        assert!(is_sticker_bundle_id(&sticker_balloon.app.bundle_id));
        let smeta = extract_balloon_fallback_metadata(&sticker_balloon);
        assert_eq!(smeta.attachments.len(), 1);
        assert_eq!(smeta.accessibility_label.as_deref(), Some("See you at five"));
        assert_eq!(smeta.fallback_text.as_deref(), Some("See you at five"));

        // 5. Missing/corrupt bp on first-party CheckIn/Poll degrades to Unknown without error
        for bid in [BALLOON_SAFETY_MONITOR, BALLOON_POLLS, BALLOON_FIND_MY] {
            let malformed = BalloonPayload {
                app: ExtensionApp {
                    name: "FirstParty".into(),
                    adam_id: None,
                    bundle_id: bid.into(),
                },
                text: "Fallback caption".into(),
                xml: None,
                participants: vec![],
                sender_guid: None,
                group_name: None,
                balloon_part: Some(vec![0xde, 0xad, 0xbe, 0xef]),
            };
            assert!(matches!(
                classify_balloon(&malformed).unwrap(),
                ParsedBalloon::Unknown(_)
            ));
            assert_eq!(
                extract_balloon_fallback_metadata(&malformed).fallback_text.as_deref(),
                Some("Fallback caption")
            );
        }
    }
}
