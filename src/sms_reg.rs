//! Phone Number (`tel:`) Silent-SMS Registration & SMS/MMS Relay Protocol
//! (`src/sms_reg.rs`).
//!
//! # Purpose
//!
//! 1. Silent-SMS phone-number verification (`REG-REQ` / `REG-RESP`,
//!    `IDSPhoneNumberCredential`, `ids-sms-registration`) behind a pluggable
//!    [`SmsGateway`] trait.
//! 2. Clean-room Text Message Forwarding (SMS/MMS Relay over APNs/IDS topic
//!    `com.apple.private.alloy.sms`) wire codecs, pairing/readiness state
//!    machine, capability diagnostics, and event decoders for relaying SMS/MMS
//!    through a paired iPhone on the same Apple ID.
//!
//! # Hardware Boundary
//!
//! Live `tel:` registration requires a real cellular SIM card and baseband/modem
//! (or carrier SMS gateway bridge) able to send an outbound SMS to Apple's
//! carrier-specific short code and receive Apple's silent `REG-RESP` SMS back.
//! This module provides the complete pure-Rust wire codec, nonce correlation,
//! and credential assembly so any caller with a modem/SIM adapter can plug into
//! [`SmsGateway`].

use crate::error::{IMessageError, Result};
use crate::messages::{BValue, DeviceTarget, random_uuid, uuid_string, write_bplist};
use rand::RngCore;
use std::time::Duration;

/// Pluggable cellular SMS transport (real SIM/modem or test mock).
pub trait SmsGateway {
    /// Send a silent verification SMS (`REG-REQ?...`) to Apple's gateway short code.
    fn send_sms(&mut self, destination_number: &str, body: &str) -> Result<()>;
    /// Wait up to `timeout` for the next incoming SMS (`REG-RESP?...`).
    fn recv_sms(&mut self, timeout: Duration) -> Result<Option<String>>;
}

/// Outbound silent-SMS registration request (`REG-REQ?v=3;t=...;r=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegReqMessage {
    /// Protocol version (Apple uses `3`).
    pub version: u32,
    /// Raw 32-byte APNs push token.
    pub push_token: Vec<u8>,
    /// Random correlation nonce (8-16 bytes) echoed in `REG-RESP`.
    pub reg_nonce: Vec<u8>,
    /// Optional carrier MCC/MNC hint.
    pub plmn: Option<String>,
}

impl RegReqMessage {
    /// Generate a fresh `REG-REQ` v3 message with a random 8-byte nonce.
    pub fn new(push_token: Vec<u8>, plmn: Option<String>) -> Self {
        let mut nonce = vec![0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self {
            version: 3,
            push_token,
            reg_nonce: nonce,
            plmn,
        }
    }

    /// Format as Apple's exact `REG-REQ?v=3;t=<HEX>;r=<HEX>` SMS body.
    pub fn format_sms(&self) -> String {
        let mut s = format!(
            "REG-REQ?v={};t={};r={}",
            self.version,
            hex::encode_upper(&self.push_token),
            hex::encode_upper(&self.reg_nonce),
        );
        if let Some(plmn) = &self.plmn {
            s.push_str(";p=");
            s.push_str(plmn);
        }
        s
    }

    /// Parse a `REG-REQ?...` SMS string back into its fields.
    pub fn parse_sms(body: &str) -> Result<Self> {
        let rest = body
            .trim()
            .strip_prefix("REG-REQ?")
            .ok_or_else(|| IMessageError::Protocol("SMS does not start with REG-REQ?".into()))?;
        let mut version = None;
        let mut token = None;
        let mut nonce = None;
        let mut plmn = None;
        for part in rest.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            match k.trim() {
                "v" => version = v.trim().parse::<u32>().ok(),
                "t" => {
                    token = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-REQ t hex: {e}")))?,
                    );
                }
                "r" => {
                    nonce = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-REQ r hex: {e}")))?,
                    );
                }
                "p" => plmn = Some(v.trim().to_owned()),
                _ => {}
            }
        }
        Ok(Self {
            version: version.ok_or_else(|| IMessageError::Protocol("REG-REQ missing v".into()))?,
            push_token: token.ok_or_else(|| IMessageError::Protocol("REG-REQ missing t".into()))?,
            reg_nonce: nonce.ok_or_else(|| IMessageError::Protocol("REG-REQ missing r".into()))?,
            plmn,
        })
    }
}

/// Inbound silent-SMS registration response (`REG-RESP?v=3;r=...;n=...;s=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegRespMessage {
    pub version: u32,
    /// Echoed correlation nonce (`r`).
    pub reg_nonce: Vec<u8>,
    /// Verified E.164 phone number (`n`, e.g. `+14085551234`).
    pub phone_number: String,
    /// Apple SMS gateway signature / token (`s`).
    pub signature: Vec<u8>,
    /// Optional status code (`e`, 0 = OK).
    pub status: Option<i32>,
}

impl RegRespMessage {
    /// Format as a `REG-RESP?v=3;r=<HEX>;n=<E164>;s=<HEX>` SMS body.
    pub fn format_sms(&self) -> String {
        let mut out = format!(
            "REG-RESP?v={};r={};n={};s={}",
            self.version,
            hex::encode_upper(&self.reg_nonce),
            self.phone_number,
            hex::encode_upper(&self.signature),
        );
        if let Some(st) = self.status {
            out.push_str(&format!(";e={st}"));
        }
        out
    }

    /// Parse an incoming `REG-RESP?...` SMS body.
    pub fn parse_sms(body: &str) -> Result<Self> {
        let rest = body
            .trim()
            .strip_prefix("REG-RESP?")
            .ok_or_else(|| IMessageError::Protocol("SMS does not start with REG-RESP?".into()))?;
        let mut version = None;
        let mut nonce = None;
        let mut number = None;
        let mut sig = None;
        let mut status = None;
        for part in rest.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            match k.trim() {
                "v" => version = v.trim().parse::<u32>().ok(),
                "r" => {
                    nonce = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-RESP r hex: {e}")))?,
                    );
                }
                "n" => number = Some(v.trim().to_owned()),
                "s" => {
                    let raw = v.trim();
                    sig = Some(
                        hex::decode(raw)
                            .or_else(|_| {
                                base64::Engine::decode(
                                    &base64::engine::general_purpose::STANDARD,
                                    raw,
                                )
                            })
                            .map_err(|e| IMessageError::Protocol(format!("REG-RESP s: {e}")))?,
                    );
                }
                "e" => status = v.trim().parse::<i32>().ok(),
                _ => {}
            }
        }
        Ok(Self {
            version: version.ok_or_else(|| IMessageError::Protocol("REG-RESP missing v".into()))?,
            reg_nonce: nonce.ok_or_else(|| IMessageError::Protocol("REG-RESP missing r".into()))?,
            phone_number: number
                .ok_or_else(|| IMessageError::Protocol("REG-RESP missing n".into()))?,
            signature: sig.ok_or_else(|| IMessageError::Protocol("REG-RESP missing s".into()))?,
            status,
        })
    }

    /// Normalized `tel:+...` IDS URI.
    pub fn tel_uri(&self) -> String {
        if self.phone_number.starts_with("tel:") {
            self.phone_number.clone()
        } else if self.phone_number.starts_with('+') {
            format!("tel:{}", self.phone_number)
        } else {
            format!("tel:+{}", self.phone_number)
        }
    }
}

/// Verified phone-number credential matching Apple's `IDSPhoneNumberCredential`
/// (`telURI`, `credential`, `credentialType`) ready for IDS `id-register`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneNumberCredential {
    pub tel_uri: String,
    /// Gateway signature bytes from `REG-RESP` (`s`).
    pub credential: Vec<u8>,
    /// Credential type (`0` = SMS gateway signature).
    pub credential_type: u32,
}

impl PhoneNumberCredential {
    /// Build the IDS `authentication-data` plist dict for phone-number registration.
    pub fn to_ids_auth_dict(&self) -> plist::Dictionary {
        let mut d = plist::Dictionary::new();
        d.insert("phone-number".into(), plist::Value::String(self.tel_uri.clone()));
        d.insert("sig".into(), plist::Value::Data(self.credential.clone()));
        d.insert(
            "credential-type".into(),
            plist::Value::Integer((self.credential_type as u64).into()),
        );
        d
    }
}

/// Execute the full silent-SMS phone-number challenge-response registration flow
/// against a pluggable [`SmsGateway`].
pub fn run_sms_registration(
    gateway: &mut dyn SmsGateway,
    gateway_short_code: &str,
    push_token: Vec<u8>,
    plmn: Option<String>,
    timeout: Duration,
) -> Result<PhoneNumberCredential> {
    let req = RegReqMessage::new(push_token, plmn);
    gateway.send_sms(gateway_short_code, &req.format_sms())?;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return Err(IMessageError::Network(
                "timed out waiting for Apple REG-RESP silent SMS".into(),
            ));
        }
        let Some(sms) = gateway.recv_sms(rem)? else {
            return Err(IMessageError::Network(
                "no REG-RESP silent SMS received before timeout".into(),
            ));
        };
        if !sms.trim_start().starts_with("REG-RESP?") {
            continue;
        }
        let resp = RegRespMessage::parse_sms(&sms)?;
        if let Some(st) = resp.status {
            if st != 0 {
                return Err(IMessageError::Ids(format!(
                    "Apple REG-RESP rejected with status {st}"
                )));
            }
        }
        if !crate::messages::ct_eq(&resp.reg_nonce, &req.reg_nonce) {
            return Err(IMessageError::Protocol(
                "REG-RESP nonce does not match REG-REQ".into(),
            ));
        }
        return Ok(PhoneNumberCredential {
            tel_uri: resp.tel_uri(),
            credential: resp.signature,
            credential_type: 0,
        });
    }
}

// ---------------------------------------------------------------------------
// Text Message Forwarding (SMS / MMS Relay over com.apple.private.alloy.sms)
// ---------------------------------------------------------------------------

/// APNs / IDS sub-service topic for iPhone Text Message Forwarding (SMS/MMS relay).
pub const SMS_RELAY_TOPIC: &str = crate::apns::TOPIC_SMS_RELAY;

/// Outer IDS envelope version used on `com.apple.private.alloy.sms`.
pub const SMS_RELAY_OUTER_VERSION: u64 = 1850;

/// Incoming SMS forwarded from a paired iPhone to companion devices.
pub const CMD_SMS_INCOMING: u64 = 140;

/// Incoming MMS (group text, subject, or media parts) forwarded from a paired iPhone.
pub const CMD_MMS_INCOMING: u64 = 141;

/// Pairing / Text Message Forwarding enable handshake sent from companion device to iPhone.
pub const CMD_SMS_ENABLE_REQUEST: u64 = 142;

/// Outgoing SMS queued from companion device to paired iPhone for cellular delivery.
pub const CMD_SMS_OUTGOING: u64 = 143;

/// Outgoing MMS queued from companion device to paired iPhone for cellular delivery.
pub const CMD_MMS_OUTGOING: u64 = 144;

/// Pairing confirmation / capability status reply from iPhone (`accepted`/`disabled`/`reason`).
pub const CMD_SMS_ENABLE_CONFIRM: u64 = 145;

/// Outbound SMS/MMS cellular send confirmation from paired iPhone.
pub const CMD_SMS_SEND_OK: u64 = 146;

/// SMS/MMS read-state synchronization between companion device and paired iPhone.
pub const CMD_SMS_READ_RECEIPT: u64 = 147;

/// Outbound SMS/MMS cellular send error from paired iPhone.
pub const CMD_SMS_SEND_ERROR: u64 = 149;

/// Single-segment GSM SMS character threshold above which outbound relay upgrades to MMS (`c=144`).
pub const SMS_SINGLE_SEGMENT_LIMIT: usize = 160;

/// Strip any leading `tel:` scheme and surrounding whitespace from an SMS/MMS phone handle.
pub fn normalize_sms_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("tel:"))
    {
        trimmed[4..].trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// A paired sibling iPhone (or SMS-capable own-account relay device) discovered on
/// `com.apple.private.alloy.sms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmsRelayDevice {
    /// 32-byte APNs push token of the relay iPhone.
    pub push_token: Vec<u8>,
    /// IDS session token returned by `id-query` for `com.apple.private.alloy.sms`.
    pub session_token: Vec<u8>,
    /// Own-account participant URI under which the relay device was discovered.
    pub participant: String,
    /// Whether the relay device advertises NGM-EC keys (`pair-ec`).
    pub supports_ngm: bool,
    /// Whether the relay device supports MMS multi-part payloads.
    pub supports_mms: bool,
}

impl SmsRelayDevice {
    /// Convert a [`DeviceTarget`] returned by `id-query` on `com.apple.private.alloy.sms`
    /// into an [`SmsRelayDevice`].
    pub fn from_device_target(target: &DeviceTarget) -> Self {
        Self {
            push_token: target.push_token.clone(),
            session_token: target.session_token.clone(),
            participant: target.participant.clone(),
            supports_ngm: target.ngm.is_some(),
            supports_mms: true,
        }
    }
}

/// Current Text Message Forwarding pairing/readiness state.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum SmsRelayState {
    /// No paired iPhone has confirmed Text Message Forwarding for this device yet.
    #[default]
    Unpaired,
    /// An enable/pairing request (`c = 142`) has been dispatched; waiting for iPhone confirmation.
    PairingRequested { request_guid: String },
    /// Text Message Forwarding is active and at least one relay iPhone is available.
    Paired { relay_devices: Vec<SmsRelayDevice> },
    /// Text Message Forwarding was explicitly disabled on the paired iPhone.
    Disabled,
    /// Pairing or forwarding was rejected by the iPhone (e.g. wrong PIN or user declined).
    Rejected { reason: String },
}

/// Structured readiness & diagnostic snapshot for UI/backend callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmsRelayCapabilityReport {
    /// Current pairing/forwarding state.
    pub state: SmsRelayState,
    /// Whether the APNs courier is currently subscribed to `com.apple.private.alloy.sms`.
    pub subscribed_topic: bool,
    /// Number of sibling own-account devices registered on `com.apple.private.alloy.sms`.
    pub discovered_devices: usize,
    /// Active relay devices ready to forward outbound SMS/MMS (empty unless paired).
    pub paired_devices: Vec<SmsRelayDevice>,
}

impl SmsRelayCapabilityReport {
    /// Return `true` only when the SMS relay topic is subscribed AND at least one
    /// paired iPhone is confirmed ready to forward SMS/MMS.
    pub fn is_ready(&self) -> bool {
        self.subscribed_topic
            && matches!(
                self.state,
                SmsRelayState::Paired {
                    ref relay_devices
                } if !relay_devices.is_empty()
            )
    }

    /// Concise, user-safe status description for logs and UI banners.
    pub fn diagnostic_summary(&self) -> String {
        if !self.subscribed_topic {
            return format!(
                "SMS relay unavailable: APNs courier is not subscribed to {SMS_RELAY_TOPIC}"
            );
        }
        match &self.state {
            SmsRelayState::Paired { relay_devices } if !relay_devices.is_empty() => format!(
                "SMS/MMS Text Message Forwarding ready ({} paired relay device(s))",
                relay_devices.len()
            ),
            SmsRelayState::Paired { .. } => {
                "SMS/MMS Text Message Forwarding has no active paired iPhone".into()
            }
            SmsRelayState::PairingRequested { request_guid } => format!(
                "SMS/MMS Text Message Forwarding pairing requested (guid={request_guid}); \
                 awaiting confirmation on iPhone"
            ),
            SmsRelayState::Disabled => {
                "SMS/MMS Text Message Forwarding is disabled on your iPhone".into()
            }
            SmsRelayState::Rejected { reason } => format!(
                "SMS/MMS Text Message Forwarding pairing rejected by iPhone: {reason}"
            ),
            SmsRelayState::Unpaired => {
                if self.discovered_devices == 0 {
                    "SMS/MMS Text Message Forwarding not paired: no iPhone registered on \
                     com.apple.private.alloy.sms for this Apple ID"
                        .into()
                } else {
                    format!(
                        "SMS/MMS Text Message Forwarding not yet paired ({} iPhone relay \
                         candidate(s) discovered; enable Text Message Forwarding on iPhone)",
                        self.discovered_devices
                    )
                }
            }
        }
    }

    /// Actionable user remediation hint when SMS relay is not ready, or `None` when ready.
    pub fn remediation_hint(&self) -> Option<&'static str> {
        if self.is_ready() {
            return None;
        }
        if !self.subscribed_topic {
            return Some(
                "Reconnect the APNs courier with com.apple.private.alloy.sms subscribed.",
            );
        }
        match self.state {
            SmsRelayState::PairingRequested { .. } => Some(
                "Check your iPhone and approve the Text Message Forwarding prompt (or enter the verification code).",
            ),
            SmsRelayState::Disabled | SmsRelayState::Rejected { .. } | SmsRelayState::Unpaired => {
                Some(
                    "On your iPhone (signed into the same Apple ID), open Settings -> Messages -> Text Message Forwarding and enable this device.",
                )
            }
            SmsRelayState::Paired { .. } => Some(
                "Ensure your paired iPhone is online and signed into the same Apple ID.",
            ),
        }
    }
}

/// One MIME media part carried inside an MMS relay payload (`c = 141` / `c = 144`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmsRelayContentPart {
    pub mime_type: String,
    pub filename: Option<String>,
    pub data: Vec<u8>,
}

/// Decoded incoming SMS (`c = 140`) or MMS (`c = 141`) forwarded from a paired iPhone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingSmsMessage {
    pub guid: String,
    pub sender: String,
    pub receiver: Option<String>,
    pub participants: Vec<String>,
    pub text: String,
    pub subject: Option<String>,
    pub parts: Vec<SmsRelayContentPart>,
    pub is_mms: bool,
    pub timestamp_ns: Option<u64>,
    pub service: String,
    pub verified: Option<bool>,
}

/// Outbound SMS (`c = 143`) or MMS (`c = 144`) queued for relay via a paired iPhone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingSmsMessage {
    pub guid: String,
    pub recipients: Vec<String>,
    pub text: String,
    pub subject: Option<String>,
    pub parts: Vec<SmsRelayContentPart>,
    pub reply_to_guid: Option<String>,
    pub service: String,
}

/// Return `true` when `c` belongs to the GSM 03.38 7-bit basic character set
/// (single septet). Note that ASCII backtick `` ` `` is NOT in GSM-7 and forces UCS-2;
/// `^ { } \ [ ~ ] | €` are in the GSM-7 extension table (2 septets each).
fn is_gsm7_basic_char(c: char) -> bool {
    matches!(
        c,
        '@' | '£' | '$' | '¥' | 'è' | 'é' | 'ù' | 'ì' | 'ò' | 'Ç' | '\n' | 'Ø' | 'ø' | '\r'
            | 'Å' | 'å' | 'Δ' | '_' | 'Φ' | 'Γ' | 'Λ' | 'Ω' | 'Π' | 'Ψ' | 'Σ' | 'Θ' | 'Ξ'
            | 'Æ' | 'æ' | 'ß' | 'É' | ' ' | '!' | '"' | '#' | '¤' | '%' | '&' | '\'' | '('
            | ')' | '*' | '+' | ',' | '-' | '.' | '/' | '0'..='9' | ':' | ';' | '<' | '='
            | '>' | '?' | '¡' | 'A'..='Z' | 'Ä' | 'Ö' | 'Ñ' | 'Ü' | '§' | '¿' | 'a'..='z'
            | 'ä' | 'ö' | 'ñ' | 'ü' | 'à'
    )
}

impl OutgoingSmsMessage {
    /// Construct a new outbound SMS (automatically upgrades to MMS when `requires_mms()` is true).
    pub fn new_sms(recipients: Vec<String>, text: impl Into<String>) -> Self {
        let (_, guid) = random_uuid();
        let text = text.into();
        let normalized: Vec<String> = recipients
            .into_iter()
            .map(|r| normalize_sms_handle(&r))
            .filter(|r| !r.is_empty())
            .collect();
        let mut msg = Self {
            guid,
            recipients: normalized,
            text,
            subject: None,
            parts: Vec::new(),
            reply_to_guid: None,
            service: "SMS".into(),
        };
        if msg.requires_mms() {
            msg.service = "MMS".into();
        }
        msg
    }

    /// Construct an explicit outbound MMS with optional subject and media parts.
    pub fn new_mms(
        recipients: Vec<String>,
        text: impl Into<String>,
        subject: Option<String>,
        parts: Vec<SmsRelayContentPart>,
    ) -> Self {
        let (_, guid) = random_uuid();
        let normalized: Vec<String> = recipients
            .into_iter()
            .map(|r| normalize_sms_handle(&r))
            .filter(|r| !r.is_empty())
            .collect();
        Self {
            guid,
            recipients: normalized,
            text: text.into(),
            subject,
            parts,
            reply_to_guid: None,
            service: "MMS".into(),
        }
    }

    /// Return `true` when carrier/protocol constraints require MMS (`c = 144`)
    /// instead of single-segment SMS (`c = 143`): group recipients (`> 1`),
    /// subject present, media parts present, or text exceeding a single SMS
    /// segment (160 GSM 03.38 7-bit septets, counting extension characters
    /// `^ { } \ [ ~ ] | €` as 2 septets, or 70 UTF-16 code units for UCS-2 text).
    pub fn requires_mms(&self) -> bool {
        if self.recipients.len() > 1
            || self.subject.as_deref().is_some_and(|s| !s.is_empty())
            || !self.parts.is_empty()
        {
            return true;
        }
        let mut septets = 0usize;
        let mut gsm7 = true;
        for c in self.text.chars() {
            if matches!(c, '^' | '{' | '}' | '\\' | '[' | '~' | ']' | '|' | '€') {
                septets += 2;
            } else if is_gsm7_basic_char(c) {
                septets += 1;
            } else {
                gsm7 = false;
                break;
            }
        }
        if gsm7 {
            septets > SMS_SINGLE_SEGMENT_LIMIT
        } else {
            self.text.encode_utf16().count() > 70
        }
    }

    /// Effective service label (`"MMS"` or `"SMS"`) derived dynamically from current fields.
    pub fn effective_service(&self) -> &'static str {
        if self.requires_mms() {
            "MMS"
        } else {
            "SMS"
        }
    }

    /// Relay command ID (`144` for MMS, `143` for SMS).
    pub fn command_id(&self) -> u64 {
        if self.requires_mms() {
            CMD_MMS_OUTGOING
        } else {
            CMD_SMS_OUTGOING
        }
    }

    /// Encode this outbound SMS/MMS message as an inner bplist payload for
    /// encrypted delivery on `com.apple.private.alloy.sms`.
    pub fn encode_inner_bplist(&self) -> Result<Vec<u8>> {
        if self.recipients.is_empty() {
            return Err(IMessageError::Protocol(
                "cannot encode outbound SMS/MMS relay message with 0 recipients".into(),
            ));
        }
        let service = if self.requires_mms() { "MMS" } else { "SMS" };
        let mut entries = vec![
            ("g".into(), BValue::str(&self.guid)),
            (
                "d".into(),
                BValue::Array(
                    self.recipients
                        .iter()
                        .map(|r| BValue::str(r))
                        .collect(),
                ),
            ),
            ("srv".into(), BValue::str(service)),
            ("t".into(), BValue::str(&self.text)),
            ("v".into(), BValue::str("1")),
        ];
        if let Some(subj) = self.subject.as_deref().filter(|s| !s.is_empty()) {
            entries.push(("sb".into(), BValue::str(subj)));
        }
        if let Some(rt) = self.reply_to_guid.as_deref().filter(|s| !s.is_empty()) {
            entries.push(("rt".into(), BValue::str(rt)));
        }
        if !self.parts.is_empty() {
            entries.push(("parts".into(), encode_content_parts(&self.parts)));
        }
        Ok(write_bplist(&BValue::Dict(entries)))
    }
}

/// Decoded pairing/enable confirmation (`c = 145`) from a paired iPhone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmsRelayEnableResponse {
    pub accepted: bool,
    pub disabled: bool,
    pub request_guid: Option<String>,
    pub pin: Option<String>,
    pub reason: Option<String>,
    /// Whether this `c = 145` response arrived inside an authenticated encrypted
    /// envelope from a known sibling device (`Some(true)`), vs an unencrypted
    /// outer control frame (`None`).
    pub verified: Option<bool>,
}

/// Outer APNs envelope metadata supplied when decoding a `com.apple.private.alloy.sms` frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmsRelayEventMeta {
    pub sender: Option<String>,
    pub target_uri: Option<String>,
    pub uuid: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub verified: Option<bool>,
}

/// Decoded event arriving on `com.apple.private.alloy.sms`.
#[derive(Clone, Debug, PartialEq)]
pub enum SmsRelayEvent {
    IncomingMessage(IncomingSmsMessage),
    /// Outgoing SMS (`c = 143`) or MMS (`c = 144`) carbon copy forwarded from a paired iPhone.
    OutgoingMessage(IncomingSmsMessage),
    EnableResponse(SmsRelayEnableResponse),
    SendConfirmed {
        guid: Option<String>,
        status: i64,
        verified: Option<bool>,
    },
    SendFailed {
        guid: Option<String>,
        status: Option<i64>,
        error: Option<String>,
        verified: Option<bool>,
    },
    ReadReceipt {
        guid: Option<String>,
        sender: Option<String>,
        timestamp_ns: Option<u64>,
        verified: Option<bool>,
    },
    Unknown {
        command: i64,
        raw: plist::Dictionary,
    },
}

/// Stateful protocol state machine tracking Text Message Forwarding pairing and
/// send readiness across device discovery and `c = 142` / `c = 145` exchanges.
#[derive(Clone, Debug, Default)]
pub struct SmsRelayStateMachine {
    state: SmsRelayState,
    discovered: Vec<SmsRelayDevice>,
}

impl SmsRelayStateMachine {
    /// Create a fresh state machine starting in [`SmsRelayState::Unpaired`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Current forwarding state.
    pub fn state(&self) -> &SmsRelayState {
        &self.state
    }

    /// Last discovered `com.apple.private.alloy.sms` sibling devices.
    pub fn discovered_devices(&self) -> &[SmsRelayDevice] {
        &self.discovered
    }

    /// Active paired relay devices (empty unless in [`SmsRelayState::Paired`]).
    pub fn relay_devices(&self) -> &[SmsRelayDevice] {
        match &self.state {
            SmsRelayState::Paired { relay_devices } => relay_devices.as_slice(),
            _ => &[],
        }
    }

    /// Refresh the list of discovered sibling devices from `id-query`.
    /// If currently `Paired` and all relay devices disappear, transitions back to `Unpaired`.
    pub fn update_discovered_devices(&mut self, devices: Vec<SmsRelayDevice>) {
        self.discovered = devices.clone();
        if let SmsRelayState::Paired { relay_devices } = &mut self.state {
            if devices.is_empty() {
                self.state = SmsRelayState::Unpaired;
            } else {
                *relay_devices = devices;
            }
        }
    }

    /// Record that a `c = 142` pairing/enable request was sent.
    pub fn begin_pairing(&mut self, request_guid: impl Into<String>) {
        self.state = SmsRelayState::PairingRequested {
            request_guid: request_guid.into(),
        };
    }

    /// Mark Text Message Forwarding as paired with `devices` (e.g. restored from
    /// persisted state or confirmed out-of-band).
    pub fn mark_paired(&mut self, devices: Vec<SmsRelayDevice>) {
        self.discovered = devices.clone();
        if devices.is_empty() {
            self.state = SmsRelayState::Unpaired;
        } else {
            self.state = SmsRelayState::Paired {
                relay_devices: devices,
            };
        }
    }

    /// Apply an incoming `c = 145` enable/pairing confirmation from the iPhone.
    ///
    /// Security invariants:
    /// - Rejects unauthenticated (`verified != Some(true)`) control frames without
    ///   mutating state (returns `false`).
    /// - Transitions to `Paired` (or `Rejected`) ONLY when currently in
    ///   `PairingRequested { request_guid }` AND `resp.request_guid` correlates
    ///   with that pending request.
    /// - Transitions to `Disabled` only from `Paired` or `PairingRequested` when
    ///   authenticated (`verified == Some(true)`).
    pub fn apply_enable_response(
        &mut self,
        resp: &SmsRelayEnableResponse,
        refreshed_devices: Option<Vec<SmsRelayDevice>>,
    ) -> bool {
        if resp.verified != Some(true) {
            return false;
        }
        if resp.disabled {
            let valid_disable = match &self.state {
                SmsRelayState::Paired { .. } => true,
                SmsRelayState::PairingRequested {
                    request_guid: expected_guid,
                } => {
                    // If the disable response carries a request_guid, require it to
                    // match the pending pairing request.
                    match resp.request_guid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        Some(got) => {
                            !expected_guid.trim().is_empty()
                                && got.eq_ignore_ascii_case(expected_guid.trim())
                        }
                        None => true,
                    }
                }
                _ => false,
            };
            if !valid_disable {
                return false;
            }
            if let Some(devs) = refreshed_devices {
                self.discovered = devs;
            }
            self.state = SmsRelayState::Disabled;
            return true;
        }
        let SmsRelayState::PairingRequested {
            request_guid: expected_guid,
        } = &self.state
        else {
            return false;
        };
        let expected_trimmed = expected_guid.trim();
        if expected_trimmed.is_empty() {
            return false;
        }
        let matches_guid = resp
            .request_guid
            .as_deref()
            .map(str::trim)
            .is_some_and(|g| g.eq_ignore_ascii_case(expected_trimmed));
        if !matches_guid {
            return false;
        }
        if let Some(devs) = refreshed_devices {
            self.discovered = devs;
        }
        if resp.accepted {
            if self.discovered.is_empty() {
                self.state = SmsRelayState::Rejected {
                    reason: "iPhone confirmed forwarding, but no relay device token is available"
                        .into(),
                };
            } else {
                self.state = SmsRelayState::Paired {
                    relay_devices: self.discovered.clone(),
                };
            }
        } else {
            self.state = SmsRelayState::Rejected {
                reason: resp
                    .reason
                    .clone()
                    .unwrap_or_else(|| "Text Message Forwarding pairing was declined".into()),
            };
        }
        true
    }

    /// Whether outbound SMS/MMS relay sends are currently permitted.
    pub fn can_send(&self) -> bool {
        matches!(
            self.state,
            SmsRelayState::Paired {
                ref relay_devices
            } if !relay_devices.is_empty()
        )
    }

    /// Guard checked prior to sending an outbound SMS/MMS relay message; returns
    /// the active paired relay devices or an actionable error describing why
    /// forwarding is unavailable.
    pub fn ensure_send_ready(&self) -> Result<&[SmsRelayDevice]> {
        match &self.state {
            SmsRelayState::Paired { relay_devices } if !relay_devices.is_empty() => {
                Ok(relay_devices.as_slice())
            }
            _ => {
                let report = self.capability_report(true);
                let hint = report.remediation_hint().unwrap_or("");
                Err(IMessageError::Protocol(format!(
                    "{}. {hint}",
                    report.diagnostic_summary()
                )))
            }
        }
    }

    /// Produce a capability & diagnostics snapshot given whether `SMS_RELAY_TOPIC`
    /// is currently subscribed on the active APNs courier.
    pub fn capability_report(&self, subscribed_topic: bool) -> SmsRelayCapabilityReport {
        SmsRelayCapabilityReport {
            state: self.state.clone(),
            subscribed_topic,
            discovered_devices: self.discovered.len(),
            paired_devices: self.relay_devices().to_vec(),
        }
    }
}

fn encode_content_parts(parts: &[SmsRelayContentPart]) -> BValue {
    BValue::Array(
        parts
            .iter()
            .map(|p| {
                let mut d = vec![
                    ("data".into(), BValue::data(&p.data)),
                    ("mime".into(), BValue::str(&p.mime_type)),
                ];
                if let Some(name) = p.filename.as_deref().filter(|s| !s.is_empty()) {
                    d.push(("name".into(), BValue::str(name)));
                }
                BValue::Dict(d)
            })
            .collect(),
    )
}

fn parse_content_parts(dict: &plist::Dictionary) -> Vec<SmsRelayContentPart> {
    let arr = dict
        .get("parts")
        .or_else(|| dict.get("attachments"))
        .or_else(|| dict.get("m"))
        .and_then(plist::Value::as_array);
    let Some(items) = arr else {
        return Vec::new();
    };
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let Some(d) = item.as_dictionary() else {
            continue;
        };
        let mime_type = d
            .get("mime")
            .or_else(|| d.get("mimeType"))
            .or_else(|| d.get("content-type"))
            .and_then(plist::Value::as_string)
            .unwrap_or("application/octet-stream")
            .to_owned();
        let filename = d
            .get("name")
            .or_else(|| d.get("filename"))
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        let data = d
            .get("data")
            .or_else(|| d.get("payload"))
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        parts.push(SmsRelayContentPart {
            mime_type,
            filename,
            data,
        });
    }
    parts
}

fn dict_guid(dict: &plist::Dictionary, keys: &[&str], fallback: Option<&str>) -> Option<String> {
    for k in keys {
        if let Some(v) = dict.get(*k) {
            if let Some(s) = v.as_string() {
                if !s.trim().is_empty() {
                    return Some(s.trim().to_owned());
                }
            }
            if let Some(b) = v.as_data() {
                if b.len() == 16 {
                    return Some(uuid_string(b));
                }
            }
        }
    }
    fallback.map(str::to_owned)
}

/// Encode a `c = 142` Text Message Forwarding enable/pairing request inner bplist.
pub fn encode_enable_request_payload(request_guid: &str, device_name: Option<&str>) -> Vec<u8> {
    let mut entries = vec![
        ("g".into(), BValue::str(request_guid)),
        ("op".into(), BValue::str("enable")),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(name) = device_name.map(str::trim).filter(|s| !s.is_empty()) {
        entries.push(("dn".into(), BValue::str(name)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Encode a `c = 145` Text Message Forwarding confirmation reply inner bplist.
pub fn encode_enable_response_payload(resp: &SmsRelayEnableResponse) -> Vec<u8> {
    let mut entries = vec![
        ("accepted".into(), BValue::Bool(resp.accepted)),
        ("disabled".into(), BValue::Bool(resp.disabled)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(g) = resp.request_guid.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("g".into(), BValue::str(g)));
    }
    if let Some(pin) = resp.pin.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("pin".into(), BValue::str(pin)));
    }
    if let Some(reason) = resp.reason.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("reason".into(), BValue::str(reason)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Encode an incoming SMS (`c = 140`) or MMS (`c = 141`) inner bplist (useful for
/// relay simulators and round-trip testing).
pub fn encode_incoming_sms_payload(msg: &IncomingSmsMessage) -> Vec<u8> {
    let mut entries = vec![
        ("g".into(), BValue::str(&msg.guid)),
        ("s".into(), BValue::str(&msg.sender)),
        ("srv".into(), BValue::str(&msg.service)),
        ("t".into(), BValue::str(&msg.text)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(rcv) = msg.receiver.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("r".into(), BValue::str(rcv)));
    }
    if !msg.participants.is_empty() {
        entries.push((
            "p".into(),
            BValue::Array(msg.participants.iter().map(|p| BValue::str(p)).collect()),
        ));
    }
    if let Some(subj) = msg.subject.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("sb".into(), BValue::str(subj)));
    }
    if let Some(ts) = msg.timestamp_ns {
        entries.push(("ts".into(), BValue::UInt(ts)));
    }
    if !msg.parts.is_empty() {
        entries.push(("parts".into(), encode_content_parts(&msg.parts)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Encode a `c = 146` SMS/MMS send confirmation inner bplist.
pub fn encode_send_ok_payload(guid: &str, status: i64) -> Vec<u8> {
    write_bplist(&BValue::Dict(vec![
        ("g".into(), BValue::str(guid)),
        ("s".into(), BValue::Int(status)),
        ("v".into(), BValue::str("1")),
    ]))
}

/// Encode a `c = 147` SMS/MMS read receipt inner bplist.
pub fn encode_read_receipt_payload(
    guid: &str,
    sender: Option<&str>,
    timestamp_ns: Option<u64>,
) -> Vec<u8> {
    let mut entries = vec![
        ("g".into(), BValue::str(guid)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(s) = sender.filter(|s| !s.is_empty()) {
        entries.push(("s".into(), BValue::str(s)));
    }
    if let Some(ts) = timestamp_ns {
        entries.push(("ts".into(), BValue::UInt(ts)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Encode a `c = 149` SMS/MMS send failure inner bplist.
pub fn encode_send_error_payload(
    guid: &str,
    status: Option<i64>,
    error: Option<&str>,
) -> Vec<u8> {
    let mut entries = vec![
        ("g".into(), BValue::str(guid)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(st) = status {
        entries.push(("fR".into(), BValue::Int(st)));
    }
    if let Some(err) = error.filter(|s| !s.is_empty()) {
        entries.push(("fRM".into(), BValue::str(err)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Decode a `com.apple.private.alloy.sms` command dictionary (either decrypted
/// inner bplist or unencrypted control outer dict) into an [`SmsRelayEvent`].
pub fn decode_sms_relay_event(
    command: i64,
    dict: &plist::Dictionary,
    meta: &SmsRelayEventMeta,
) -> Result<SmsRelayEvent> {
    match command as u64 {
        CMD_SMS_INCOMING | CMD_MMS_INCOMING | CMD_SMS_OUTGOING | CMD_MMS_OUTGOING => {
            let is_outgoing = matches!(command as u64, CMD_SMS_OUTGOING | CMD_MMS_OUTGOING);
            let is_mms = matches!(command as u64, CMD_MMS_INCOMING | CMD_MMS_OUTGOING);
            let guid = dict_guid(dict, &["g", "guid", "U"], meta.uuid.as_deref())
                .unwrap_or_else(|| random_uuid().1);
            let sender = dict
                .get("s")
                .or_else(|| dict.get("sender"))
                .or_else(|| dict.get("from"))
                .and_then(plist::Value::as_string)
                .map(normalize_sms_handle)
                .or_else(|| meta.sender.as_deref().map(normalize_sms_handle))
                .unwrap_or_default();
            let participants = dict
                .get("p")
                .or_else(|| dict.get("participants"))
                .or_else(|| dict.get("d"))
                .map(|val| {
                    if let Some(arr) = val.as_array() {
                        arr.iter()
                            .filter_map(plist::Value::as_string)
                            .map(normalize_sms_handle)
                            .filter(|s| !s.is_empty())
                            .take(crate::messages::MAX_MESSAGE_PARTICIPANTS)
                            .collect::<Vec<_>>()
                    } else if let Some(single) = val.as_string() {
                        let norm = normalize_sms_handle(single);
                        if norm.is_empty() {
                            Vec::new()
                        } else {
                            vec![norm]
                        }
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();
            let receiver = dict
                .get("r")
                .or_else(|| dict.get("receiver"))
                .and_then(plist::Value::as_string)
                .map(normalize_sms_handle)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    if is_outgoing {
                        participants.first().cloned()
                    } else {
                        None
                    }
                })
                .or_else(|| meta.target_uri.as_deref().map(normalize_sms_handle));
            let text = dict
                .get("t")
                .or_else(|| dict.get("text"))
                .or_else(|| dict.get("body"))
                .and_then(plist::Value::as_string)
                .unwrap_or_default()
                .to_owned();
            let subject = dict
                .get("sb")
                .or_else(|| dict.get("subject"))
                .and_then(plist::Value::as_string)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let parts = parse_content_parts(dict);
            let timestamp_ns = dict
                .get("ts")
                .or_else(|| dict.get("timestamp"))
                .and_then(plist::Value::as_unsigned_integer)
                .or(meta.timestamp_ns);
            let service = dict
                .get("srv")
                .or_else(|| dict.get("service"))
                .and_then(plist::Value::as_string)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    if is_mms || !parts.is_empty() {
                        "MMS".into()
                    } else {
                        "SMS".into()
                    }
                });
            let msg = IncomingSmsMessage {
                guid,
                sender,
                receiver,
                participants,
                text,
                subject,
                parts,
                is_mms: is_mms || service.eq_ignore_ascii_case("MMS"),
                timestamp_ns,
                service,
                verified: meta.verified,
            };
            if is_outgoing {
                Ok(SmsRelayEvent::OutgoingMessage(msg))
            } else {
                Ok(SmsRelayEvent::IncomingMessage(msg))
            }
        }
        CMD_SMS_ENABLE_CONFIRM => {
            let disabled = dict
                .get("disabled")
                .and_then(plist::Value::as_boolean)
                .unwrap_or(false);
            let accepted = !disabled
                && dict
                    .get("accepted")
                    .or_else(|| dict.get("enabled"))
                    .and_then(plist::Value::as_boolean)
                    .unwrap_or(false);
            let request_guid = dict_guid(dict, &["g", "guid", "fU", "U"], meta.uuid.as_deref());
            let pin = dict
                .get("pin")
                .or_else(|| dict.get("code"))
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            let reason = dict
                .get("reason")
                .or_else(|| dict.get("fRM"))
                .or_else(|| dict.get("error"))
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            Ok(SmsRelayEvent::EnableResponse(SmsRelayEnableResponse {
                accepted,
                disabled,
                request_guid,
                pin,
                reason,
                verified: meta.verified,
            }))
        }
        CMD_SMS_SEND_OK => {
            let guid = dict_guid(dict, &["g", "guid", "fU", "U"], meta.uuid.as_deref());
            let status = dict
                .get("s")
                .or_else(|| dict.get("status"))
                .and_then(plist::Value::as_signed_integer)
                .unwrap_or(0);
            Ok(SmsRelayEvent::SendConfirmed {
                guid,
                status,
                verified: meta.verified,
            })
        }
        CMD_SMS_READ_RECEIPT => {
            let guid = dict_guid(dict, &["g", "guid", "fU", "U"], meta.uuid.as_deref());
            let sender = dict
                .get("s")
                .or_else(|| dict.get("sender"))
                .or_else(|| dict.get("sP"))
                .and_then(plist::Value::as_string)
                .map(normalize_sms_handle)
                .or_else(|| meta.sender.as_deref().map(normalize_sms_handle));
            let timestamp_ns = dict
                .get("ts")
                .or_else(|| dict.get("e"))
                .and_then(plist::Value::as_unsigned_integer)
                .or(meta.timestamp_ns);
            Ok(SmsRelayEvent::ReadReceipt {
                guid,
                sender,
                timestamp_ns,
                verified: meta.verified,
            })
        }
        CMD_SMS_SEND_ERROR => {
            let guid = dict_guid(dict, &["g", "guid", "fU", "U"], meta.uuid.as_deref());
            let status = dict
                .get("fR")
                .or_else(|| dict.get("status"))
                .or_else(|| dict.get("code"))
                .and_then(plist::Value::as_signed_integer);
            let error = dict
                .get("fRM")
                .or_else(|| dict.get("error"))
                .or_else(|| dict.get("reason"))
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            Ok(SmsRelayEvent::SendFailed {
                guid,
                status,
                error,
                verified: meta.verified,
            })
        }
        _ => Ok(SmsRelayEvent::Unknown {
            command,
            raw: dict.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSimGateway {
        sent: Vec<(String, String)>,
        reply_number: String,
        reply_sig: Vec<u8>,
        corrupt_nonce: bool,
    }

    impl SmsGateway for MockSimGateway {
        fn send_sms(&mut self, dest: &str, body: &str) -> Result<()> {
            self.sent.push((dest.to_owned(), body.to_owned()));
            Ok(())
        }

        fn recv_sms(&mut self, _timeout: Duration) -> Result<Option<String>> {
            let (_, body) = self.sent.last().unwrap();
            let req = RegReqMessage::parse_sms(body)?;
            let mut nonce = req.reg_nonce;
            if self.corrupt_nonce {
                nonce[0] ^= 0xff;
            }
            let resp = RegRespMessage {
                version: 3,
                reg_nonce: nonce,
                phone_number: self.reply_number.clone(),
                signature: self.reply_sig.clone(),
                status: Some(0),
            };
            Ok(Some(resp.format_sms()))
        }
    }

    #[test]
    fn sms_reg_req_resp_and_state_machine_roundtrip() {
        let token = vec![0xAB; 32];
        let mut gw = MockSimGateway {
            sent: Vec::new(),
            reply_number: "+14085550199".into(),
            reply_sig: vec![0xDE, 0xAD, 0xBE, 0xEF],
            corrupt_nonce: false,
        };
        let cred = run_sms_registration(
            &mut gw,
            "447786205094",
            token.clone(),
            Some("310410".into()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(cred.tel_uri, "tel:+14085550199");
        assert_eq!(cred.credential, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let dict = cred.to_ids_auth_dict();
        assert_eq!(
            dict.get("phone-number").and_then(plist::Value::as_string),
            Some("tel:+14085550199")
        );

        // Mismatched nonce must be rejected.
        let mut bad_gw = MockSimGateway {
            sent: Vec::new(),
            reply_number: "+14085550199".into(),
            reply_sig: vec![1, 2, 3],
            corrupt_nonce: true,
        };
        assert!(run_sms_registration(
            &mut bad_gw,
            "447786205094",
            token,
            None,
            Duration::from_secs(5),
        )
        .is_err());
    }

    #[test]
    fn sms_relay_auto_mms_cutoff_and_outbound_codec() {
        let short = OutgoingSmsMessage::new_sms(vec!["tel:+14155550199".into()], "a".repeat(160));
        assert_eq!(short.recipients, vec!["+14155550199"]);
        assert!(!short.requires_mms());
        assert_eq!(short.command_id(), CMD_SMS_OUTGOING);
        assert_eq!(short.service, "SMS");

        // 161 chars crosses single-segment SMS limit -> upgrades to MMS (c=144).
        let long = OutgoingSmsMessage::new_sms(vec!["+14155550199".into()], "a".repeat(161));
        assert!(long.requires_mms());
        assert_eq!(long.command_id(), CMD_MMS_OUTGOING);
        assert_eq!(long.service, "MMS");

        // Group SMS (>1 recipient) upgrades to MMS.
        let group = OutgoingSmsMessage::new_sms(
            vec!["+14155550199".into(), "+14155550100".into()],
            "hi group",
        );
        assert!(group.requires_mms());
        assert_eq!(group.command_id(), CMD_MMS_OUTGOING);

        // Attachment part upgrades to MMS and round-trips through bplist.
        let mms = OutgoingSmsMessage::new_mms(
            vec!["+14155550199".into()],
            "photo attached",
            Some("Trip".into()),
            vec![SmsRelayContentPart {
                mime_type: "image/jpeg".into(),
                filename: Some("pic.jpg".into()),
                data: vec![0xFF, 0xD8, 0xFF, 0xD9],
            }],
        );
        assert!(mms.requires_mms());
        assert_eq!(mms.command_id(), CMD_MMS_OUTGOING);
        let raw = mms.encode_inner_bplist().unwrap();
        let dict = plist::from_bytes::<plist::Value>(&raw)
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(dict["srv"].as_string(), Some("MMS"));
        assert_eq!(dict["sb"].as_string(), Some("Trip"));
        assert_eq!(dict["t"].as_string(), Some("photo attached"));
        let parts = parse_content_parts(&dict);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].mime_type, "image/jpeg");
        assert_eq!(parts[0].filename.as_deref(), Some("pic.jpg"));
        assert_eq!(parts[0].data, vec![0xFF, 0xD8, 0xFF, 0xD9]);

        // 0 recipients must fail cleanly.
        let empty = OutgoingSmsMessage::new_sms(vec![], "hi");
        assert!(empty.encode_inner_bplist().is_err());
    }

    #[test]
    fn sms_relay_command_codecs_roundtrip_all_commands() {
        let meta = SmsRelayEventMeta {
            sender: Some("tel:+14155550123".into()),
            target_uri: Some("tel:+14155550999".into()),
            uuid: Some("11111111-2222-4333-8444-555555555555".into()),
            timestamp_ns: Some(1_700_000_000_000),
            verified: Some(true),
        };

        // 1. Incoming SMS (c=140)
        let sms_in = IncomingSmsMessage {
            guid: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE".into(),
            sender: "+14155550123".into(),
            receiver: Some("+14155550999".into()),
            participants: vec!["+14155550123".into(), "+14155550999".into()],
            text: "green bubble hello".into(),
            subject: None,
            parts: vec![],
            is_mms: false,
            timestamp_ns: Some(42),
            service: "SMS".into(),
            verified: Some(true),
        };
        let d140 = plist::from_bytes::<plist::Value>(&encode_incoming_sms_payload(&sms_in))
            .unwrap()
            .into_dictionary()
            .unwrap();
        let ev140 = decode_sms_relay_event(CMD_SMS_INCOMING as i64, &d140, &meta).unwrap();
        assert_eq!(ev140, SmsRelayEvent::IncomingMessage(sms_in));

        // 2. Incoming MMS (c=141)
        let mms_in = IncomingSmsMessage {
            guid: "BBBBBBBB-BBBB-4CCC-8DDD-EEEEEEEEEEEE".into(),
            sender: "+14155550123".into(),
            receiver: Some("+14155550999".into()),
            participants: vec!["+14155550123".into(), "+14155550124".into()],
            text: "group photo".into(),
            subject: Some("Dinner".into()),
            parts: vec![SmsRelayContentPart {
                mime_type: "image/png".into(),
                filename: Some("menu.png".into()),
                data: vec![1, 2, 3, 4],
            }],
            is_mms: true,
            timestamp_ns: Some(99),
            service: "MMS".into(),
            verified: Some(true),
        };
        let d141 = plist::from_bytes::<plist::Value>(&encode_incoming_sms_payload(&mms_in))
            .unwrap()
            .into_dictionary()
            .unwrap();
        let ev141 = decode_sms_relay_event(CMD_MMS_INCOMING as i64, &d141, &meta).unwrap();
        assert_eq!(ev141, SmsRelayEvent::IncomingMessage(mms_in));

        // 3. Enable request (c=142) payload fields
        let req142 = encode_enable_request_payload("REQ-GUID-1", Some("MacBook Pro"));
        let d142 = plist::from_bytes::<plist::Value>(&req142)
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(d142["g"].as_string(), Some("REQ-GUID-1"));
        assert_eq!(d142["dn"].as_string(), Some("MacBook Pro"));
        assert_eq!(d142["op"].as_string(), Some("enable"));

        // 4. Enable confirm (c=145)
        let confirm = SmsRelayEnableResponse {
            accepted: true,
            disabled: false,
            request_guid: Some("REQ-GUID-1".into()),
            pin: Some("482910".into()),
            reason: None,
            verified: meta.verified,
        };
        let d145 = plist::from_bytes::<plist::Value>(&encode_enable_response_payload(&confirm))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            decode_sms_relay_event(CMD_SMS_ENABLE_CONFIRM as i64, &d145, &meta).unwrap(),
            SmsRelayEvent::EnableResponse(confirm)
        );

        // 5. Send OK (c=146)
        let d146 = plist::from_bytes::<plist::Value>(&encode_send_ok_payload("MSG-1", 0))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            decode_sms_relay_event(CMD_SMS_SEND_OK as i64, &d146, &meta).unwrap(),
            SmsRelayEvent::SendConfirmed {
                guid: Some("MSG-1".into()),
                status: 0,
                verified: Some(true),
            }
        );

        // 6. Read receipt (c=147)
        let d147 = plist::from_bytes::<plist::Value>(&encode_read_receipt_payload(
            "MSG-1",
            Some("tel:+14155550123"),
            Some(777),
        ))
        .unwrap()
        .into_dictionary()
        .unwrap();
        assert_eq!(
            decode_sms_relay_event(CMD_SMS_READ_RECEIPT as i64, &d147, &meta).unwrap(),
            SmsRelayEvent::ReadReceipt {
                guid: Some("MSG-1".into()),
                sender: Some("+14155550123".into()),
                timestamp_ns: Some(777),
                verified: Some(true),
            }
        );

        // 7. Send error (c=149)
        let d149 = plist::from_bytes::<plist::Value>(&encode_send_error_payload(
            "MSG-2",
            Some(503),
            Some("No cellular service on paired iPhone"),
        ))
        .unwrap()
        .into_dictionary()
        .unwrap();
        assert_eq!(
            decode_sms_relay_event(CMD_SMS_SEND_ERROR as i64, &d149, &meta).unwrap(),
            SmsRelayEvent::SendFailed {
                guid: Some("MSG-2".into()),
                status: Some(503),
                error: Some("No cellular service on paired iPhone".into()),
                verified: Some(true),
            }
        );
    }

    #[test]
    fn sms_relay_state_machine_lifecycle_and_diagnostics() {
        let mut sm = SmsRelayStateMachine::new();
        assert!(!sm.can_send());
        let unpaired_report = sm.capability_report(true);
        assert!(!unpaired_report.is_ready());
        assert!(unpaired_report.diagnostic_summary().contains("not paired"));
        assert!(unpaired_report
            .remediation_hint()
            .unwrap()
            .contains("Text Message Forwarding"));
        let err = sm.ensure_send_ready().unwrap_err().to_string();
        assert!(err.contains("Text Message Forwarding"));

        // Unsubscribed APNs topic also reports not ready even if paired.
        let iphone = SmsRelayDevice {
            push_token: vec![0xAA; 32],
            session_token: vec![0x11; 16],
            participant: "mailto:me@example.com".into(),
            supports_ngm: true,
            supports_mms: true,
        };
        sm.update_discovered_devices(vec![iphone.clone()]);
        sm.begin_pairing("REQ-42");
        assert!(matches!(
            sm.state(),
            SmsRelayState::PairingRequested { request_guid } if request_guid == "REQ-42"
        ));
        assert!(!sm.can_send());

        // Unauthenticated / unencrypted c=145 MUST be ignored without transitioning state.
        assert!(!sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: true,
                disabled: false,
                request_guid: Some("REQ-42".into()),
                pin: None,
                reason: None,
                verified: None,
            },
            None,
        ));
        assert!(matches!(
            sm.state(),
            SmsRelayState::PairingRequested { request_guid } if request_guid == "REQ-42"
        ));
        // Authenticated c=145 with mismatched request_guid MUST also be ignored.
        assert!(!sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: true,
                disabled: false,
                request_guid: Some("WRONG-GUID".into()),
                pin: None,
                reason: None,
                verified: Some(true),
            },
            None,
        ));
        assert!(!sm.can_send());

        // Authenticated iPhone confirmation with matching request_guid -> Paired & ready.
        assert!(sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: true,
                disabled: false,
                request_guid: Some("REQ-42".into()),
                pin: None,
                reason: None,
                verified: Some(true),
            },
            None,
        ));
        assert!(sm.can_send());
        assert_eq!(sm.ensure_send_ready().unwrap().len(), 1);
        assert!(sm.capability_report(true).is_ready());
        assert!(sm.capability_report(true).remediation_hint().is_none());
        assert!(!sm.capability_report(false).is_ready());

        // Spoofed unauthenticated disable MUST be ignored.
        assert!(!sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: false,
                disabled: true,
                request_guid: None,
                pin: None,
                reason: None,
                verified: None,
            },
            None,
        ));
        assert!(sm.can_send());

        // Authenticated iPhone disables forwarding -> Disabled.
        assert!(sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: false,
                disabled: true,
                request_guid: None,
                pin: None,
                reason: None,
                verified: Some(true),
            },
            None,
        ));
        assert_eq!(sm.state(), &SmsRelayState::Disabled);
        assert!(!sm.can_send());
        assert!(sm.capability_report(true).diagnostic_summary().contains("disabled"));

        // Re-initiate pairing and receive authenticated rejection with matching GUID -> Rejected.
        sm.begin_pairing("REQ-43");
        assert!(sm.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: false,
                disabled: false,
                request_guid: Some("REQ-43".into()),
                pin: None,
                reason: Some("PIN mismatch".into()),
                verified: Some(true),
            },
            None,
        ));
        assert_eq!(
            sm.state(),
            &SmsRelayState::Rejected {
                reason: "PIN mismatch".into()
            }
        );
        assert!(sm.capability_report(true).diagnostic_summary().contains("PIN mismatch"));

        // UCS-2 (> 70 UTF-16 code units) automatically upgrades SMS to MMS.
        let ucs2_short = OutgoingSmsMessage::new_sms(vec!["+14155550123".into()], "😀".repeat(35));
        assert!(!ucs2_short.requires_mms());
        let ucs2_long = OutgoingSmsMessage::new_sms(vec!["+14155550123".into()], "😀".repeat(36));
        assert!(ucs2_long.requires_mms());
        assert_eq!(ucs2_long.command_id(), CMD_MMS_OUTGOING);
        assert_eq!(ucs2_long.effective_service(), "MMS");

        // GSM-7 2-septet extension chars (`[`, `{`, `€`) count as 2 septets each:
        // 80 × '[' = 160 septets (fits SMS), 81 × '[' = 162 septets (requires MMS).
        let gsm_ext_fit = OutgoingSmsMessage::new_sms(vec!["+14155550123".into()], "[".repeat(80));
        assert!(!gsm_ext_fit.requires_mms());
        let gsm_ext_over = OutgoingSmsMessage::new_sms(vec!["+14155550123".into()], "[".repeat(81));
        assert!(gsm_ext_over.requires_mms());

        // Backtick '`' is NOT in GSM-7 so it triggers UCS-2 70-code-unit limit.
        let backtick_71 =
            OutgoingSmsMessage::new_sms(vec!["+14155550123".into()], format!("`{}", "a".repeat(70)));
        assert!(backtick_71.requires_mms());

        // Empty pending request_guid fails closed AND rejected response must NOT mutate `discovered`.
        let mut sm_guard = SmsRelayStateMachine::new();
        sm_guard.update_discovered_devices(vec![iphone.clone()]);
        sm_guard.begin_pairing("   ");
        assert!(!sm_guard.apply_enable_response(
            &SmsRelayEnableResponse {
                accepted: true,
                disabled: false,
                request_guid: Some("ANY".into()),
                pin: None,
                reason: None,
                verified: Some(true),
            },
            Some(vec![]),
        ));
        assert_eq!(
            sm_guard.discovered_devices().len(),
            1,
            "rejected enable response must not overwrite discovered devices"
        );

        // mark_paired then losing all discovered devices reverts to Unpaired.
        sm.mark_paired(vec![iphone]);
        assert!(sm.can_send());
        sm.update_discovered_devices(vec![]);
        assert_eq!(sm.state(), &SmsRelayState::Unpaired);
        assert!(!sm.can_send());
    }

    #[test]
    fn normalize_sms_handle_utf8_safe_and_participants_capped() {
        // Multi-byte UTF-8 boundary split at byte index 4 (e.g. "CAFÉ") must not panic.
        assert_eq!(normalize_sms_handle("CAFÉ"), "CAFÉ");
        assert_eq!(normalize_sms_handle("  CAFÉ  "), "CAFÉ");
        assert_eq!(normalize_sms_handle("😀"), "😀");
        assert_eq!(normalize_sms_handle("a😀b"), "a😀b");
        assert_eq!(normalize_sms_handle("tel:+14155550100"), "+14155550100");
        assert_eq!(normalize_sms_handle("TEL: +14155550100 "), "+14155550100");

        // Decoded SMS/MMS participant lists are capped to MAX_MESSAGE_PARTICIPANTS (64).
        let mut d = plist::Dictionary::new();
        d.insert("s".into(), plist::Value::String("CAFÉ".into()));
        d.insert(
            "p".into(),
            plist::Value::Array(
                (0..100)
                    .map(|i| plist::Value::String(format!("tel:+1555000{i:04}")))
                    .collect(),
            ),
        );
        let meta = SmsRelayEventMeta::default();
        let ev = decode_sms_relay_event(CMD_MMS_INCOMING as i64, &d, &meta).unwrap();
        match ev {
            SmsRelayEvent::IncomingMessage(msg) => {
                assert_eq!(msg.sender, "CAFÉ");
                assert_eq!(msg.participants.len(), crate::messages::MAX_MESSAGE_PARTICIPANTS);
            }
            other => panic!("expected IncomingMessage, got {other:?}"),
        }
    }

    #[test]
    fn decode_outgoing_sms_and_mms_carbon_copies() {
        let out_sms = OutgoingSmsMessage::new_sms(vec!["tel:+14155550199".into()], "sent from phone");
        let sms_raw = out_sms.encode_inner_bplist().unwrap();
        let sms_dict = plist::from_bytes::<plist::Value>(&sms_raw)
            .unwrap()
            .into_dictionary()
            .unwrap();
        let meta = SmsRelayEventMeta {
            sender: Some("tel:+14155550100".into()),
            target_uri: Some("tel:+14155550100".into()),
            uuid: Some(out_sms.guid.clone()),
            timestamp_ns: Some(123_456),
            verified: Some(true),
        };
        let ev143 = decode_sms_relay_event(CMD_SMS_OUTGOING as i64, &sms_dict, &meta).unwrap();
        match ev143 {
            SmsRelayEvent::OutgoingMessage(msg) => {
                assert_eq!(msg.guid, out_sms.guid);
                assert_eq!(msg.sender, "+14155550100");
                assert_eq!(msg.receiver.as_deref(), Some("+14155550199"));
                assert_eq!(msg.participants, vec!["+14155550199"]);
                assert_eq!(msg.text, "sent from phone");
                assert!(!msg.is_mms);
                assert_eq!(msg.verified, Some(true));
            }
            other => panic!("expected OutgoingMessage for c=143, got {other:?}"),
        }

        let out_mms = OutgoingSmsMessage::new_mms(
            vec!["+14155550199".into(), "+14155550188".into()],
            "",
            Some("Weekend".into()),
            vec![SmsRelayContentPart {
                mime_type: "image/jpeg".into(),
                filename: Some("photo.jpg".into()),
                data: vec![0xFF, 0xD8, 0xFF],
            }],
        );
        let mms_raw = out_mms.encode_inner_bplist().unwrap();
        let mms_dict = plist::from_bytes::<plist::Value>(&mms_raw)
            .unwrap()
            .into_dictionary()
            .unwrap();
        let ev144 = decode_sms_relay_event(CMD_MMS_OUTGOING as i64, &mms_dict, &meta).unwrap();
        match ev144 {
            SmsRelayEvent::OutgoingMessage(msg) => {
                assert_eq!(msg.guid, out_mms.guid);
                assert_eq!(msg.participants, vec!["+14155550199", "+14155550188"]);
                assert_eq!(msg.subject.as_deref(), Some("Weekend"));
                assert_eq!(msg.parts.len(), 1);
                assert!(msg.is_mms);
            }
            other => panic!("expected OutgoingMessage for c=144, got {other:?}"),
        }
    }
}
