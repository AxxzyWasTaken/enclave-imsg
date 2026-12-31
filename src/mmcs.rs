//! Apple MMCS (`MMCS.framework` / `IMTransferAgent`) attachment download and
//! decryption for V1 (AES-256-CTR), V2 (`PCSMMCS2` AES-SIV manifest + HMAC-authenticated
//! AES-256-CTR chunks), and CloudKit record assets (AES-KW + AES-128-CFB).
//!
//! All HTTP transfers enforce:
//! - Strict Apple MMCS domain and URL validation (no SSRF, no query/fragment/CRLF
//!   injection, HTTPS-only unless explicitly opted in for loopback tests).
//! - Redirects disabled (`redirects(0)`) with Apple TLS roots.
//! - Bounded reads (`MAX_MMCS_DOWNLOAD_BYTES` / `MAX_MMCS_META_BYTES`).
//! - Secret key zeroization on drop and mandatory MAC verification on V2 chunks.

use crate::error::{IMessageError, Result};
use crate::mmcs_proto;
use crate::pcs;
use crate::pcs_zone;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use aes_siv::siv::CmacSiv;
use aes_siv::KeyInit as SivKeyInit;
use hmac::{Hmac, Mac};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Maximum attachment download size (256 MiB).
pub const MAX_MMCS_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

/// Default streamed attachment download cap (100 MiB).
pub const DEFAULT_ATTACHMENT_MAX_BYTES: usize = 100 * 1024 * 1024;

/// Maximum streamed size for an MMCS-offloaded APNs message payload (8 MiB).
pub const MAX_OFFLOADED_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum protobuf metadata response size (16 MiB).
pub const MAX_MMCS_META_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of MMCS containers retained concurrently in an assembly LRU cache.
pub const MAX_CONTAINER_CACHE_ENTRIES: usize = 8;

/// Maximum total bytes retained concurrently across cached MMCS containers (64 MiB).
pub const MAX_CONTAINER_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum attempts for idempotent MMCS HTTP operations (1 initial + 2 retries).
const MMCS_MAX_ATTEMPTS: usize = 3;

/// Initial exponential backoff delay before retrying transient MMCS HTTP failures.
const MMCS_BASE_BACKOFF_MS: u64 = 250;

/// Upper bound on server-supplied `Retry-After` delays for MMCS requests.
const MMCS_MAX_RETRY_AFTER_SECS: u64 = 15;

/// Canonical media type descriptor mapping file extension, MIME type, and Apple UTI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaTypeInfo {
    pub extension: &'static str,
    pub mime_type: &'static str,
    pub uti: &'static str,
}

pub const MEDIA_HEIC: MediaTypeInfo = MediaTypeInfo {
    extension: "heic",
    mime_type: "image/heic",
    uti: "public.heic",
};
pub const MEDIA_JPEG: MediaTypeInfo = MediaTypeInfo {
    extension: "jpg",
    mime_type: "image/jpeg",
    uti: "public.jpeg",
};
pub const MEDIA_PNG: MediaTypeInfo = MediaTypeInfo {
    extension: "png",
    mime_type: "image/png",
    uti: "public.png",
};
pub const MEDIA_GIF: MediaTypeInfo = MediaTypeInfo {
    extension: "gif",
    mime_type: "image/gif",
    uti: "com.compuserve.gif",
};
pub const MEDIA_AVIF: MediaTypeInfo = MediaTypeInfo {
    extension: "avif",
    mime_type: "image/avif",
    uti: "public.avif",
};
pub const MEDIA_WEBP: MediaTypeInfo = MediaTypeInfo {
    extension: "webp",
    mime_type: "image/webp",
    uti: "org.webmproject.webp",
};
pub const MEDIA_MP4: MediaTypeInfo = MediaTypeInfo {
    extension: "mp4",
    mime_type: "video/mp4",
    uti: "public.mpeg-4",
};
pub const MEDIA_MOV: MediaTypeInfo = MediaTypeInfo {
    extension: "mov",
    mime_type: "video/quicktime",
    uti: "com.apple.quicktime-movie",
};
pub const MEDIA_CAF: MediaTypeInfo = MediaTypeInfo {
    extension: "caf",
    mime_type: "audio/x-caf",
    uti: "com.apple.coreaudio-format",
};
pub const MEDIA_M4A: MediaTypeInfo = MediaTypeInfo {
    extension: "m4a",
    mime_type: "audio/mp4",
    uti: "public.mpeg-4-audio",
};
pub const MEDIA_MP3: MediaTypeInfo = MediaTypeInfo {
    extension: "mp3",
    mime_type: "audio/mpeg",
    uti: "public.mp3",
};
pub const MEDIA_WAV: MediaTypeInfo = MediaTypeInfo {
    extension: "wav",
    mime_type: "audio/wav",
    uti: "com.microsoft.waveform-audio",
};
pub const MEDIA_AAC: MediaTypeInfo = MediaTypeInfo {
    extension: "aac",
    mime_type: "audio/aac",
    uti: "public.aac-audio",
};
pub const MEDIA_AMR: MediaTypeInfo = MediaTypeInfo {
    extension: "amr",
    mime_type: "audio/amr",
    uti: "org.3gpp.adaptive-multi-rate-audio",
};
pub const MEDIA_OGG: MediaTypeInfo = MediaTypeInfo {
    extension: "ogg",
    mime_type: "audio/ogg",
    uti: "org.xiph.ogg",
};
pub const MEDIA_OPUS: MediaTypeInfo = MediaTypeInfo {
    extension: "opus",
    mime_type: "audio/opus",
    uti: "org.xiph.opus",
};
pub const MEDIA_PDF: MediaTypeInfo = MediaTypeInfo {
    extension: "pdf",
    mime_type: "application/pdf",
    uti: "com.adobe.pdf",
};
pub const MEDIA_VCARD: MediaTypeInfo = MediaTypeInfo {
    extension: "vcf",
    mime_type: "text/vcard",
    uti: "public.vcard",
};
pub const MEDIA_TEXT: MediaTypeInfo = MediaTypeInfo {
    extension: "txt",
    mime_type: "text/plain",
    uti: "public.plain-text",
};

/// Detect media content type from raw magic bytes (HEIC/HEIF, AVIF, JPEG, PNG,
/// GIF, WebP, MP4, MOV, CAF, M4A, WAV, AMR/AMR-WB, Ogg/Opus, PDF). Panic-free
/// on arbitrarily short or malformed buffers.
pub fn detect_media_type_from_bytes(data: &[u8]) -> Option<MediaTypeInfo> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(MEDIA_PNG);
    }
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(MEDIA_JPEG);
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some(MEDIA_GIF);
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" {
        if &data[8..12] == b"WEBP" {
            return Some(MEDIA_WEBP);
        }
        if &data[8..12] == b"WAVE" {
            return Some(MEDIA_WAV);
        }
    }
    if data.len() >= 6 && &data[0..4] == b"caff" {
        return Some(MEDIA_CAF);
    }
    if data.starts_with(b"#!AMR\n") || data.starts_with(b"#!AMR-WB\n") {
        return Some(MEDIA_AMR);
    }
    if data.starts_with(b"OggS") {
        // RFC 7845 §5.1: Ogg Opus BOS page carries `OpusHead` immediately after
        // the 27-byte Ogg page header and `page_segments` lacing table.
        if data.len() >= 27 {
            let page_segments = data[26] as usize;
            let payload_off = 27 + page_segments;
            if data
                .get(payload_off..payload_off + 8)
                .is_some_and(|sig| sig == b"OpusHead")
            {
                return Some(MEDIA_OPUS);
            }
        }
        return Some(MEDIA_OGG);
    }
    if data.starts_with(b"%PDF-") {
        return Some(MEDIA_PDF);
    }
    // ISOBMFF `ftyp` container: HEIC/HEIF, QuickTime MOV, M4A audio, MP4 video.
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if box_size < 12 {
            return None;
        }
        let ftyp_end = box_size.min(data.len()).min(256);
        let major = &data[8..12];
        let compat = if ftyp_end >= 16 { &data[16..ftyp_end] } else { &[] };
        let has_brand = |brands: &[&[u8; 4]]| {
            brands.iter().any(|b| major == &b[..])
                || compat
                    .chunks_exact(4)
                    .any(|c| brands.iter().any(|b| c == &b[..]))
        };

        const AVIF_BRANDS: &[&[u8; 4]] = &[b"avif", b"avis"];
        const HEIC_BRANDS: &[&[u8; 4]] = &[
            b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"heim", b"heis",
        ];
        const MOV_BRANDS: &[&[u8; 4]] = &[b"qt  "];
        const M4A_BRANDS: &[&[u8; 4]] = &[b"M4A ", b"M4B ", b"M4P "];
        const MP4_BRANDS: &[&[u8; 4]] = &[
            b"isom", b"iso2", b"mp41", b"mp42", b"avc1", b"M4V ", b"dash", b"msnv", b"mp71",
        ];

        // Check AVIF before HEIC because AVIF files frequently list `mif1`/`msf1`
        // in their compatible brands list.
        if has_brand(AVIF_BRANDS) {
            return Some(MEDIA_AVIF);
        }
        if has_brand(HEIC_BRANDS) {
            return Some(MEDIA_HEIC);
        }
        if has_brand(MOV_BRANDS) {
            return Some(MEDIA_MOV);
        }
        if has_brand(M4A_BRANDS) {
            return Some(MEDIA_M4A);
        }
        if has_brand(MP4_BRANDS) {
            return Some(MEDIA_MP4);
        }
    }
    None
}

/// Map a filename or extension (case-insensitive, with or without leading dot)
/// to a [`MediaTypeInfo`].
pub fn media_type_for_extension(ext_or_filename: &str) -> Option<MediaTypeInfo> {
    let trimmed = ext_or_filename.trim();
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let ext = match basename.rsplit_once('.') {
        Some((_, e)) => e,
        None => basename,
    };
    match ext.to_ascii_lowercase().as_str() {
        "heic" | "heif" => Some(MEDIA_HEIC),
        "avif" => Some(MEDIA_AVIF),
        "jpg" | "jpeg" => Some(MEDIA_JPEG),
        "png" => Some(MEDIA_PNG),
        "gif" => Some(MEDIA_GIF),
        "webp" => Some(MEDIA_WEBP),
        "mp4" | "m4v" => Some(MEDIA_MP4),
        "mov" | "qt" => Some(MEDIA_MOV),
        "caf" => Some(MEDIA_CAF),
        "m4a" | "m4b" => Some(MEDIA_M4A),
        "mp3" => Some(MEDIA_MP3),
        "wav" => Some(MEDIA_WAV),
        "aac" => Some(MEDIA_AAC),
        "amr" | "awb" => Some(MEDIA_AMR),
        "ogg" | "oga" => Some(MEDIA_OGG),
        "opus" => Some(MEDIA_OPUS),
        "pdf" => Some(MEDIA_PDF),
        "vcf" => Some(MEDIA_VCARD),
        "txt" => Some(MEDIA_TEXT),
        _ => None,
    }
}

/// Map a MIME content-type string (ignoring optional `; ...` parameters) to a
/// [`MediaTypeInfo`].
pub fn media_type_for_mime(mime: &str) -> Option<MediaTypeInfo> {
    let base = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match base.as_str() {
        "image/heic" | "image/heif" | "image/heic-sequence" | "image/heif-sequence" => {
            Some(MEDIA_HEIC)
        }
        "image/avif" => Some(MEDIA_AVIF),
        "image/jpeg" | "image/jpg" => Some(MEDIA_JPEG),
        "image/png" => Some(MEDIA_PNG),
        "image/gif" => Some(MEDIA_GIF),
        "image/webp" => Some(MEDIA_WEBP),
        "video/mp4" | "video/x-m4v" => Some(MEDIA_MP4),
        "video/quicktime" => Some(MEDIA_MOV),
        "audio/x-caf" | "audio/caf" => Some(MEDIA_CAF),
        "audio/mp4" | "audio/x-m4a" | "audio/m4a" => Some(MEDIA_M4A),
        "audio/mpeg" | "audio/mp3" => Some(MEDIA_MP3),
        "audio/wav" | "audio/x-wav" | "audio/wave" => Some(MEDIA_WAV),
        "audio/aac" => Some(MEDIA_AAC),
        "audio/amr" | "audio/amr-wb" => Some(MEDIA_AMR),
        "audio/ogg" | "application/ogg" => Some(MEDIA_OGG),
        "audio/opus" => Some(MEDIA_OPUS),
        "application/pdf" => Some(MEDIA_PDF),
        "text/vcard" | "text/x-vcard" => Some(MEDIA_VCARD),
        "text/plain" => Some(MEDIA_TEXT),
        _ => None,
    }
}

/// Map an Apple Uniform Type Identifier (UTI) to a [`MediaTypeInfo`].
pub fn media_type_for_uti(uti: &str) -> Option<MediaTypeInfo> {
    match uti.trim().to_ascii_lowercase().as_str() {
        "public.heic" | "public.heif" | "public.heif-standard" => Some(MEDIA_HEIC),
        "public.avif" => Some(MEDIA_AVIF),
        "public.jpeg" => Some(MEDIA_JPEG),
        "public.png" => Some(MEDIA_PNG),
        "com.compuserve.gif" => Some(MEDIA_GIF),
        "org.webmproject.webp" | "public.webp" => Some(MEDIA_WEBP),
        "public.mpeg-4" | "com.apple.m4v-video" => Some(MEDIA_MP4),
        "com.apple.quicktime-movie" => Some(MEDIA_MOV),
        "com.apple.coreaudio-format" => Some(MEDIA_CAF),
        "public.mpeg-4-audio" | "com.apple.m4a-audio" => Some(MEDIA_M4A),
        "public.mp3" => Some(MEDIA_MP3),
        "com.microsoft.waveform-audio" => Some(MEDIA_WAV),
        "public.aac-audio" => Some(MEDIA_AAC),
        "org.3gpp.adaptive-multi-rate-audio" | "org.3gpp.adaptive-multi-rate-wideband-audio" => {
            Some(MEDIA_AMR)
        }
        "org.xiph.ogg" | "org.xiph.ogg-audio" => Some(MEDIA_OGG),
        "org.xiph.opus" => Some(MEDIA_OPUS),
        "com.adobe.pdf" => Some(MEDIA_PDF),
        "public.vcard" => Some(MEDIA_VCARD),
        "public.plain-text" | "public.utf8-plain-text" => Some(MEDIA_TEXT),
        _ => None,
    }
}

/// Resolve canonical [`MediaTypeInfo`] from any combination of raw payload bytes,
/// filename/extension, MIME type, and Apple UTI. Prefers magic bytes when present
/// while honoring `.m4a` / `audio/mp4` hints for ISO-BMFF voice notes whose `ftyp`
/// uses generic `isom`/`mp42` brands and `.opus` / `audio/opus` hints for Ogg
/// containers.
pub fn resolve_media_type(
    data: Option<&[u8]>,
    filename: Option<&str>,
    mime: Option<&str>,
    uti: Option<&str>,
) -> Option<MediaTypeInfo> {
    let hint = filename
        .and_then(media_type_for_extension)
        .or_else(|| mime.and_then(media_type_for_mime))
        .or_else(|| uti.and_then(media_type_for_uti));

    if let Some(bytes) = data {
        if let Some(detected) = detect_media_type_from_bytes(bytes) {
            // Audio-only M4A voice notes often carry generic `isom`/`mp42` brands.
            if detected == MEDIA_MP4 && hint == Some(MEDIA_M4A) {
                return Some(MEDIA_M4A);
            }
            // Opus audio travels inside an Ogg (`OggS`) container.
            if detected == MEDIA_OGG && hint == Some(MEDIA_OPUS) {
                return Some(MEDIA_OPUS);
            }
            return Some(detected);
        }
    }
    hint
}

pub(crate) fn is_retryable_status(code: u16) -> bool {
    matches!(code, 408 | 429 | 500 | 502 | 503 | 504)
}

pub(crate) fn parse_retry_after(header_val: Option<&str>) -> Option<Duration> {
    let raw = header_val?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.min(MMCS_MAX_RETRY_AFTER_SECS)))
}

pub(crate) fn compute_retry_delay(attempt: usize, retry_after: Option<Duration>) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(Duration::from_secs(MMCS_MAX_RETRY_AFTER_SECS));
    }
    let mult = 1u64.checked_shl(attempt.min(4) as u32).unwrap_or(16);
    Duration::from_millis(MMCS_BASE_BACKOFF_MS.saturating_mul(mult).min(5_000))
}

/// Execute an idempotent MMCS HTTP call with bounded retries on transient
/// `408`/`429`/`5xx` statuses and transport errors (honoring capped `Retry-After`).
pub(crate) fn call_with_retry<F>(label: &str, mut make_call: F) -> Result<ureq::Response>
where
    F: FnMut() -> std::result::Result<ureq::Response, ureq::Error>,
{
    for attempt in 0..MMCS_MAX_ATTEMPTS {
        match make_call() {
            Ok(resp) => return Ok(resp),
            Err(ureq::Error::Status(code, resp)) => {
                let retry_after = parse_retry_after(resp.header("Retry-After"));
                if is_retryable_status(code) && attempt + 1 < MMCS_MAX_ATTEMPTS {
                    let delay = compute_retry_delay(attempt, retry_after);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    continue;
                }
                return Err(IMessageError::Network(format!("{label}: HTTP {code}")));
            }
            Err(ureq::Error::Transport(t)) => {
                if attempt + 1 < MMCS_MAX_ATTEMPTS {
                    let delay = compute_retry_delay(attempt, None);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    continue;
                }
                return Err(IMessageError::Network(format!("{label}: {t}")));
            }
        }
    }
    Err(IMessageError::Network(format!(
        "{label}: retries exhausted"
    )))
}

/// Allowed Apple-owned domains for untrusted/sender-supplied MMCS URLs and gateway hosts.
const ALLOWED_APPLE_MMCS_DOMAINS: &[&str] = &[
    "icloud-content.com",
    "icloud.com",
    "apple-cloudkit.com",
    "apple.com",
    "mzstatic.com",
    "cdn-apple.com",
    "me.com",
];

/// Additional cloud-storage domains that Apple's authenticated `AuthorizeGetResponse` /
/// `AuthorizePutResponse` container requests may reference (never permitted for
/// untrusted sender-supplied MMCS URLs).
const ALLOWED_CONTAINER_STORAGE_DOMAINS: &[&str] = &[
    "content-storage-download.googleapis.com",
];

type HmacSha256 = Hmac<Sha256>;

/// Build a `ureq::Agent` configured for MMCS transfers: Apple TLS root trust,
/// 30s connect / 60s read-write idle timeouts (so large 100+ MB videos finish
/// without hitting a hard 60s total cap), and HTTP redirects strictly disabled.
pub fn mmcs_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(60))
        .timeout_write(Duration::from_secs(60))
        .redirects(0)
        .tls_config(crate::tls::apple_tls_config())
        .build()
}

fn host_matches_domain_list(lower: &str, domains: &[&str]) -> bool {
    domains.iter().any(|suffix| {
        lower == *suffix
            || (lower.len() > suffix.len()
                && lower.ends_with(suffix)
                && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
    })
}

fn is_apple_cloud_s3_or_blob_host(lower: &str) -> bool {
    if let Some(prefix) = lower.strip_suffix(".blob.core.windows.net") {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    let Some(rest) = lower.strip_suffix(".amazonaws.com") else {
        return false;
    };
    let labels: Vec<&str> = rest.split('.').collect();
    match labels.as_slice() {
        // <bucket>.s3.amazonaws.com
        [bucket, "s3"] => !bucket.is_empty(),
        // <bucket>.s3.<region>.amazonaws.com
        [bucket, "s3", region] => !bucket.is_empty() && !region.is_empty(),
        // <bucket>.s3.dualstack.<region>.amazonaws.com (e.g. us-std-00001.s3.dualstack.us-east-1.amazonaws.com)
        [bucket, "s3", "dualstack", region] => !bucket.is_empty() && !region.is_empty(),
        _ => false,
    }
}

fn validate_mmcs_host_syntax(host: &str) -> Result<String> {
    if host.is_empty() || host.len() > 253 {
        return Err(IMessageError::Protocol(format!(
            "invalid MMCS host length: {}",
            host.len()
        )));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(IMessageError::Protocol(format!(
            "malformed MMCS host: {host}"
        )));
    }
    for ch in host.chars() {
        if matches!(ch, '?' | '#' | ':' | '\r' | '\n' | '\\' | '/' | '@')
            || ch.is_control()
            || ch.is_whitespace()
            || !ch.is_ascii()
        {
            return Err(IMessageError::Protocol(format!(
                "forbidden character in MMCS host: {host:?}"
            )));
        }
        if !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '.') {
            return Err(IMessageError::Protocol(format!(
                "invalid DNS character in MMCS host: {host:?}"
            )));
        }
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(IMessageError::Protocol(format!(
            "IP literal not allowed as MMCS host: {host}"
        )));
    }
    Ok(host.to_ascii_lowercase())
}

/// Validate a bare hostname against strict Apple-owned MMCS host policy.
///
/// Rejects empty hosts, IP literals, path/query/fragment/port/CRLF/backslash
/// characters (`?`, `#`, `:`, `\r`, `\n`, `\`, `/`, `@`), and any host outside
/// Apple-owned MMCS/iCloud domains (rejects arbitrary third-party S3, Azure
/// Blob, and GCS buckets for untrusted sender-supplied URLs).
pub fn validate_apple_mmcs_host(host: &str) -> Result<()> {
    let lower = validate_mmcs_host_syntax(host)?;
    if !host_matches_domain_list(&lower, ALLOWED_APPLE_MMCS_DOMAINS) {
        return Err(IMessageError::Protocol(format!(
            "non-Apple MMCS host rejected: {host}"
        )));
    }
    Ok(())
}

/// Validate a chunk-container hostname returned by an authenticated Apple
/// `AuthorizeGetResponse` / `AuthorizePutResponse`. Permits Apple-owned MMCS
/// domains plus Apple's cloud chunk-storage backends (GCS, S3, Azure Blob).
pub(crate) fn validate_mmcs_container_host(host: &str) -> Result<()> {
    let lower = validate_mmcs_host_syntax(host)?;
    let allowed = host_matches_domain_list(&lower, ALLOWED_APPLE_MMCS_DOMAINS)
        || host_matches_domain_list(&lower, ALLOWED_CONTAINER_STORAGE_DOMAINS)
        || is_apple_cloud_s3_or_blob_host(&lower);
    if !allowed {
        return Err(IMessageError::Protocol(format!(
            "non-Apple MMCS container host rejected: {host}"
        )));
    }
    Ok(())
}

fn validate_mmcs_url_inner(
    url: &str,
    allow_insecure_http: bool,
    allow_cloud_container_hosts: bool,
) -> Result<()> {
    if url.is_empty() || url.len() > 8192 {
        return Err(IMessageError::Protocol("invalid MMCS URL length".into()));
    }
    if url
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\\' | '#' | '\0') || c.is_control())
    {
        return Err(IMessageError::Protocol(
            "forbidden control/delimiter character in MMCS URL".into(),
        ));
    }

    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !allow_insecure_http {
            return Err(IMessageError::Protocol(format!(
                "non-HTTPS MMCS URL rejected: {url}"
            )));
        }
        (false, r)
    } else {
        return Err(IMessageError::Protocol(format!(
            "unsupported scheme in MMCS URL: {url}"
        )));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(IMessageError::Protocol(format!(
            "invalid authority in MMCS URL: {authority}"
        )));
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(IMessageError::Protocol(format!(
                    "invalid port/IPv6 in MMCS authority: {authority}"
                )));
            }
            let port: u16 = p.parse().map_err(|_| {
                IMessageError::Protocol(format!("invalid port in MMCS URL: {p}"))
            })?;
            if port == 0 {
                return Err(IMessageError::Protocol("port 0 rejected in MMCS URL".into()));
            }
            (h, Some(port))
        }
        None => (authority, None),
    };

    if !is_https {
        // Insecure HTTP is strictly limited to loopback test servers even when opted in.
        if host != "127.0.0.1" && host != "localhost" {
            return Err(IMessageError::Protocol(format!(
                "insecure HTTP MMCS URL allowed only for loopback, got {host}"
            )));
        }
    } else {
        if let Some(port) = port_opt {
            if port != 443 && !allow_insecure_http {
                return Err(IMessageError::Protocol(format!(
                    "non-443 HTTPS port {port} rejected in MMCS URL"
                )));
            }
        }
        if allow_cloud_container_hosts {
            validate_mmcs_container_host(host)?;
        } else {
            validate_apple_mmcs_host(host)?;
        }
    }

    if !path_and_query.is_empty() && !path_and_query.starts_with('/') {
        return Err(IMessageError::Protocol(
            "MMCS URL path must start with '/'".into(),
        ));
    }
    Ok(())
}

/// Validate a full MMCS URL against strict HTTPS and Apple-owned domain policy.
///
/// Rejects CRLF, backslashes, fragments (`#`), userinfo (`@`), non-HTTPS schemes
/// (unless `allow_insecure_http` is set for loopback testing), and non-Apple hosts.
pub fn validate_apple_mmcs_url(url: &str, allow_insecure_http: bool) -> Result<()> {
    validate_mmcs_url_inner(url, allow_insecure_http, false)
}

/// Return `true` if `url` is a valid HTTPS URL pointing to an Apple-owned MMCS domain.
pub fn is_apple_owned_mmcs_url(url: &str) -> bool {
    validate_apple_mmcs_url(url, false).is_ok()
}

/// Return `true` if `url` is a valid loopback HTTP test URL (`http://127.0.0.1...` or `http://localhost...`).
pub(crate) fn is_loopback_http_url(url: &str) -> bool {
    url.starts_with("http://") && validate_apple_mmcs_url(url, true).is_ok()
}

/// Validate a path segment (such as `mmcs_owner`) against path traversal or injection.
pub(crate) fn validate_path_segment(seg: &str, label: &str) -> Result<()> {
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('?')
        || seg.contains('#')
        || seg.contains("..")
        || seg.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IMessageError::Protocol(format!(
            "invalid MMCS {label} segment"
        )));
    }
    Ok(())
}

/// Build and validate a container HTTP request URL from an `mmcs_proto::HttpRequest`.
pub fn build_container_url(
    req: &mmcs_proto::HttpRequest,
    allow_insecure_http: bool,
) -> Result<String> {
    let scheme = if req.scheme.is_empty() {
        "https"
    } else {
        req.scheme.as_str()
    };
    if scheme != "https" && !(allow_insecure_http && scheme == "http") {
        return Err(IMessageError::Protocol(format!(
            "rejected MMCS container scheme: {scheme}"
        )));
    }
    if req.path.chars().any(|c| matches!(c, '\r' | '\n' | '\\' | '#') || c.is_control()) {
        return Err(IMessageError::Protocol(
            "forbidden character in MMCS container path".into(),
        ));
    }
    let path = if req.path.is_empty() {
        "/".to_string()
    } else if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("/{}", req.path)
    };
    let port_suffix = match (scheme, req.port) {
        ("https", 0 | 443) => String::new(),
        ("http", 0 | 80) => String::new(),
        (_, p) if p <= u16::MAX as u32 => format!(":{p}"),
        (_, p) => {
            return Err(IMessageError::Protocol(format!(
                "invalid MMCS container port: {p}"
            )))
        }
    };
    let url = format!("{scheme}://{}{port_suffix}{path}", req.domain);
    validate_mmcs_url_inner(&url, allow_insecure_http, true)?;
    Ok(url)
}

pub(crate) fn read_bounded(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(cl) = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > max_bytes {
            return Err(IMessageError::Protocol(format!(
                "MMCS response Content-Length {cl} exceeds limit {max_bytes}"
            )));
        }
    }
    let mut buf = Vec::new();
    resp.into_reader()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| IMessageError::Network(format!("MMCS response read: {e}")))?;
    if buf.len() > max_bytes {
        return Err(IMessageError::Protocol(format!(
            "MMCS response exceeded limit of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

pub(crate) fn random_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode_upper(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---------------------------------------------------------------------------
// V1 AES-256-CTR Crypto
// ---------------------------------------------------------------------------

/// AES-256-CTR encryption/decryption (big-endian 128-bit counter).
pub fn aes256_ctr_crypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(key).expect("32-byte AES-256 key");
    let mut ctr = u128::from_be_bytes(*iv);
    let mut out = Vec::with_capacity(data.len());
    let mut block = [0u8; 16];

    for chunk in data.chunks(16) {
        block = ctr.to_be_bytes();
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block);
        cipher.encrypt_block(ga);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    block.zeroize();
    out
}

/// Decrypt an MMCS V1 iMessage attachment ciphertext using AES-256-CTR with zero IV.
pub fn decrypt_v1_attachment(decryption_key: &[u8; 32], ciphertext: &[u8]) -> Vec<u8> {
    aes256_ctr_crypt(decryption_key, &[0u8; 16], ciphertext)
}

// ---------------------------------------------------------------------------
// V2 Encrypted Chunk Manifest (`PCSMMCS2`)
// ---------------------------------------------------------------------------

/// Encrypt a [`mmcs_proto::V2ManifestChunk`] using `HKDF-SHA256(salt="PCSMMCS2", manifest_key, "", 64)`
/// and RFC 5297 AES-256-SIV with Apple's wire framing:
/// `[0x04][iv (16 B)][aes_256_siv_ct]` and SIV AAD `[iv, [0x04]]`.
pub fn encrypt_v2_manifest(
    manifest_key: &[u8],
    manifest: &mmcs_proto::V2ManifestChunk,
) -> Result<Vec<u8>> {
    if manifest_key.is_empty() {
        return Err(IMessageError::Crypto("empty V2 manifest key".into()));
    }
    let siv_key = Zeroizing::new(pcs::hkdf_sha256(Some(b"PCSMMCS2"), manifest_key, b"", 64));
    let mut cipher = CmacSiv::<aes9::Aes256>::new_from_slice(&siv_key)
        .map_err(|e| IMessageError::Crypto(format!("MMCS V2 AES-SIV key: {e}")))?;
    let encoded = manifest.encode_to_vec();
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ver = [0x04u8];
    let headers: [&[u8]; 2] = [&iv, &ver];
    let ct = cipher
        .encrypt(&headers, &encoded)
        .map_err(|_| IMessageError::Crypto("MMCS V2 manifest AES-SIV encrypt failed".into()))?;
    let mut out = Vec::with_capacity(1 + 16 + ct.len());
    out.push(0x04);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an encrypted MMCS V2 manifest blob (`[0x04][iv (16 B)][aes_256_siv_ct]`)
/// using `HKDF-SHA256(salt="PCSMMCS2", manifest_key, "", 64)` and RFC 5297 AES-256-SIV,
/// then decode the [`mmcs_proto::V2ManifestChunk`] protobuf.
pub fn decrypt_v2_manifest(
    manifest_key: &[u8],
    encrypted_manifest: &[u8],
) -> Result<mmcs_proto::V2ManifestChunk> {
    if manifest_key.is_empty() {
        return Err(IMessageError::Crypto("empty V2 manifest key".into()));
    }
    if encrypted_manifest.len() < 1 + 16 + 16 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 manifest too short ({} bytes)",
            encrypted_manifest.len()
        )));
    }
    let siv_key = Zeroizing::new(pcs::hkdf_sha256(Some(b"PCSMMCS2"), manifest_key, b"", 64));
    let mut cipher = CmacSiv::<aes9::Aes256>::new_from_slice(&siv_key)
        .map_err(|e| IMessageError::Crypto(format!("MMCS V2 AES-SIV key: {e}")))?;
    let headers: [&[u8]; 2] = [&encrypted_manifest[1..17], &encrypted_manifest[..1]];
    let pt = cipher
        .decrypt(&headers, &encrypted_manifest[17..])
        .map_err(|_| IMessageError::Crypto("MMCS V2 manifest AES-SIV decrypt failed".into()))?;
    mmcs_proto::V2ManifestChunk::decode(pt.as_slice())
        .map_err(|e| IMessageError::Protocol(format!("MMCS V2 manifest protobuf: {e}")))
}

/// Encrypt a single MMCS V2 chunk with its 33-byte chunk key (`0x04 || 32 B`).
///
/// Derives `(sig_hmac, iv_hmac, ctr_key) = HKDF-SHA256(None, key[1..33], "signature-key", 96)`,
/// computes `chunk_id_40b = HMAC-SHA256(sig_hmac, plaintext) || u32le(len) || 0u32le`,
/// computes `iv = HMAC-SHA256(iv_hmac, chunk_id_40b)[..16]`, and encrypts with AES-256-CTR.
///
/// Returns `(ciphertext, chunk_id_40b)`.
pub fn encrypt_v2_chunk(chunk_key_33: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 40])> {
    if chunk_key_33.len() != 33 || chunk_key_33[0] != 0x04 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk key must be 33 bytes starting with 0x04, got {} bytes",
            chunk_key_33.len()
        )));
    }
    let len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| IMessageError::Protocol("MMCS V2 chunk exceeds u32 length".into()))?;

    let okm = Zeroizing::new(pcs::hkdf_sha256(
        None,
        &chunk_key_33[1..33],
        b"signature-key",
        96,
    ));
    let sig_hmac = &okm[0..32];
    let iv_hmac = &okm[32..64];
    let mut ctr_key = Zeroizing::new([0u8; 32]);
    ctr_key.copy_from_slice(&okm[64..96]);

    // 40-byte chunk ID: 32-byte HMAC-SHA256(sig_hmac, SHA256(plaintext)) || u32le(len) || 0u32le
    let pt_hash = Sha256::digest(plaintext);
    let mut sig_mac =
        <HmacSha256 as Mac>::new_from_slice(sig_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    sig_mac.update(&pt_hash);
    let mac_bytes = sig_mac.finalize().into_bytes();

    let mut chunk_id = [0u8; 40];
    chunk_id[0..32].copy_from_slice(&mac_bytes);
    chunk_id[32..36].copy_from_slice(&len_u32.to_le_bytes());

    let mut iv_mac =
        <HmacSha256 as Mac>::new_from_slice(iv_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    iv_mac.update(&chunk_id);
    let iv_full = iv_mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_full[..16]);

    let ct = aes256_ctr_crypt(&ctr_key, &iv, plaintext);
    Ok((ct, chunk_id))
}

/// Decrypt and MAC-verify a single MMCS V2 chunk using its 33-byte chunk key (`0x04 || 32 B`)
/// and chunk ID / checksum.
///
/// Performs a mandatory constant-time 32-byte HMAC-SHA256 verification before returning
/// plaintext; zeroizes decrypted bytes on verification failure.
pub fn decrypt_v2_chunk(
    chunk_key_33: &[u8],
    chunk_id: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    decrypt_v2_chunk_with_len(chunk_key_33, chunk_id, ciphertext, None)
}

fn decrypt_v2_chunk_with_len(
    chunk_key_33: &[u8],
    chunk_id: &[u8],
    ciphertext: &[u8],
    orig_len: Option<u32>,
) -> Result<Vec<u8>> {
    if chunk_key_33.len() != 33 || chunk_key_33[0] != 0x04 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk key must be 33 bytes starting with 0x04, got {} bytes",
            chunk_key_33.len()
        )));
    }
    let ct_len_u32 = u32::try_from(ciphertext.len())
        .map_err(|_| IMessageError::Protocol("MMCS V2 chunk exceeds u32 length".into()))?;
    let target_len = orig_len.unwrap_or(ct_len_u32);

    let mut chunk_id_40 = [0u8; 40];
    let mac_len: usize;
    match chunk_id.len() {
        40 => {
            chunk_id_40.copy_from_slice(chunk_id);
            mac_len = 32;
        }
        41 => {
            chunk_id_40.copy_from_slice(&chunk_id[1..41]);
            mac_len = 32;
        }
        33 => {
            chunk_id_40[0..32].copy_from_slice(&chunk_id[1..33]);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 32;
        }
        32 => {
            chunk_id_40[0..32].copy_from_slice(chunk_id);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 32;
        }
        21 => {
            // Apple PCSMMCS2 truncated 20-byte MAC prefixed with 0x04
            chunk_id_40[0..20].copy_from_slice(&chunk_id[1..21]);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 20;
        }
        other => {
            return Err(IMessageError::Crypto(format!(
                "MMCS V2 invalid chunk ID length: {other}"
            )));
        }
    }

    let declared_len = u32::from_le_bytes([
        chunk_id_40[32],
        chunk_id_40[33],
        chunk_id_40[34],
        chunk_id_40[35],
    ]);
    if declared_len != ct_len_u32 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk length mismatch: chunk_id declares {declared_len}, got {ct_len_u32}"
        )));
    }
    if target_len > ct_len_u32 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk orig_len {target_len} exceeds ciphertext length {ct_len_u32}"
        )));
    }
    if target_len as usize > MAX_MMCS_DOWNLOAD_BYTES {
        return Err(IMessageError::Protocol(format!(
            "MMCS V2 chunk target_len {target_len} exceeds cap"
        )));
    }

    let okm = Zeroizing::new(pcs::hkdf_sha256(
        None,
        &chunk_key_33[1..33],
        b"signature-key",
        96,
    ));
    let sig_hmac = &okm[0..32];
    let iv_hmac = &okm[32..64];
    let mut ctr_key = Zeroizing::new([0u8; 32]);
    ctr_key.copy_from_slice(&okm[64..96]);

    let mut iv_mac =
        <HmacSha256 as Mac>::new_from_slice(iv_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    iv_mac.update(&chunk_id_40);
    let iv_full = iv_mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_full[..16]);

    let mut plaintext = aes256_ctr_crypt(&ctr_key, &iv, ciphertext);
    plaintext.resize(target_len as usize, 0);

    // Mandatory constant-time MAC verification over SHA-256(plaintext).
    let pt_hash = Sha256::digest(&plaintext);
    let mut sig_mac =
        <HmacSha256 as Mac>::new_from_slice(sig_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    sig_mac.update(&pt_hash);
    let actual_mac = sig_mac.finalize().into_bytes();
    let mut diff: u8 = 0;
    for i in 0..mac_len {
        diff |= actual_mac[i] ^ chunk_id_40[i];
    }
    if diff != 0 {
        plaintext.zeroize();
        return Err(IMessageError::Crypto(
            "MMCS V2 chunk MAC verification failed".into(),
        ));
    }

    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// CloudKit Record Asset Crypto (AES-KW + AES-128-CFB)
// ---------------------------------------------------------------------------

/// Unwrap a 24-byte `asset.protection_info` blob using `kdf_ctr_hmac(record_key, "wrapping key wrap me")`
/// via RFC 3394 AES-128 Key Unwrap to obtain the 16-byte `clearAssetKey`.
pub fn unwrap_asset_key(
    record_key: &[u8],
    asset_protection_info: &[u8],
) -> Result<Zeroizing<[u8; 16]>> {
    if asset_protection_info.len() != 24 {
        return Err(IMessageError::Crypto(format!(
            "CloudKit asset.protection_info must be 24 bytes, got {}",
            asset_protection_info.len()
        )));
    }
    let wrap_key = pcs::derive_wrapping_key(record_key);
    let unwrapped = Zeroizing::new(pcs_zone::aes_key_unwrap(
        &wrap_key[..],
        asset_protection_info,
    )?);
    if unwrapped.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "unwrapped clearAssetKey expected 16 bytes, got {}",
            unwrapped.len()
        )));
    }
    let mut clear_key = Zeroizing::new([0u8; 16]);
    clear_key.copy_from_slice(&unwrapped);
    Ok(clear_key)
}

/// Unwrap a 24-byte `asset.protection_info` blob against any candidate record
/// key (across PCS rotations) via RFC 3394 AES-128 Key Unwrap.
pub fn unwrap_asset_key_with_keys(
    record_keys: &[Vec<u8>],
    asset_protection_info: &[u8],
) -> Result<Zeroizing<[u8; 16]>> {
    if record_keys.is_empty() {
        return Err(IMessageError::Crypto(
            "no candidate record keys provided to unwrap CloudKit asset key".into(),
        ));
    }
    let mut last_err = None;
    for key in record_keys {
        if key.is_empty() {
            continue;
        }
        match unwrap_asset_key(key, asset_protection_info) {
            Ok(clear) => return Ok(clear),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        IMessageError::Crypto("no candidate record key unwrapped CloudKit asset key".into())
    }))
}

/// Unwrap a CloudKit MMCS chunk `encryption_key` (`0x02 || 24 B` AES-KW wrapped under
/// `clear_asset_key`, raw 24 B AES-KW, or `0x01 || 16 B` clear key).
pub fn unwrap_chunk_key(
    clear_asset_key: &[u8; 16],
    chunk_encryption_key: &[u8],
) -> Result<Zeroizing<[u8; 16]>> {
    let mut out = Zeroizing::new([0u8; 16]);
    match chunk_encryption_key.len() {
        25 if chunk_encryption_key[0] == 0x02 => {
            let raw = Zeroizing::new(pcs_zone::aes_key_unwrap(
                clear_asset_key,
                &chunk_encryption_key[1..25],
            )?);
            if raw.len() != 16 {
                return Err(IMessageError::Crypto(format!(
                    "unwrapped CloudKit chunk key expected 16 bytes, got {}",
                    raw.len()
                )));
            }
            out.copy_from_slice(&raw);
            Ok(out)
        }
        24 => {
            let raw = Zeroizing::new(pcs_zone::aes_key_unwrap(
                clear_asset_key,
                chunk_encryption_key,
            )?);
            if raw.len() != 16 {
                return Err(IMessageError::Crypto(format!(
                    "unwrapped CloudKit chunk key expected 16 bytes, got {}",
                    raw.len()
                )));
            }
            out.copy_from_slice(&raw);
            Ok(out)
        }
        17 if chunk_encryption_key[0] == 0x01 => {
            out.copy_from_slice(&chunk_encryption_key[1..17]);
            Ok(out)
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported CloudKit chunk encryption_key format ({other} bytes)"
        ))),
    }
}

/// AES-128-CFB-128 decryption with zero IV (`IV = [0u8; 16]`) per NIST SP 800-38A §6.3.
pub fn decrypt_aes128_cfb_zero_iv(key: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES-128 key");
    let mut feedback = [0u8; 16];
    let mut keystream = [0u8; 16];
    let mut out = Vec::with_capacity(ciphertext.len());

    for block in ciphertext.chunks(16) {
        keystream = feedback;
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut keystream);
        cipher.encrypt_block(ga);
        for (i, &c) in block.iter().enumerate() {
            out.push(c ^ keystream[i]);
        }
        if block.len() == 16 {
            feedback.copy_from_slice(block);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    out
}

/// AES-128-CFB-128 encryption with zero IV (`IV = [0u8; 16]`).
pub fn encrypt_aes128_cfb_zero_iv(key: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES-128 key");
    let mut feedback = [0u8; 16];
    let mut keystream = [0u8; 16];
    let mut out = Vec::with_capacity(plaintext.len());

    for block in plaintext.chunks(16) {
        keystream = feedback;
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut keystream);
        cipher.encrypt_block(ga);
        let mut ct_block = [0u8; 16];
        for (i, &p) in block.iter().enumerate() {
            let c = p ^ keystream[i];
            ct_block[i] = c;
            out.push(c);
        }
        if block.len() == 16 {
            feedback.copy_from_slice(&ct_block);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    out
}

// ---------------------------------------------------------------------------
// MMCS HTTP Transfer Helpers (AuthorizeGet, Container Fetch, V1/V2/Record)
// ---------------------------------------------------------------------------

/// Execute `POST {mmcs_url}/{owner}/authorizeGet` and decode [`mmcs_proto::AuthorizeGetResponse`].
pub fn authorize_get(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    protocol_flags: u32,
) -> Result<mmcs_proto::AuthorizeGetResponse> {
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    validate_path_segment(mmcs_owner, "owner")?;

    let base = mmcs_url.trim_end_matches('/');
    let has_path = base
        .split_once("://")
        .map(|(_, rest)| rest.contains('/'))
        .unwrap_or(false);
    let url = if has_path {
        format!("{base}/authorizeGet")
    } else {
        format!("{base}/{mmcs_owner}/authorizeGet")
    };
    validate_apple_mmcs_url(&url, cfg.allow_insecure_http)?;

    let body = mmcs_proto::AuthorizeGet {
        data: vec![mmcs_proto::authorize_get::GetData {
            sig: signature.to_vec(),
            token: auth_token.to_string(),
        }],
        protocol_flags,
    }
    .encode_to_vec();

    let sig_hex = hex::encode(signature);
    let auth_header = format!("{sig_hex} {auth_token}");

    let resp = call_with_retry("MMCS authorizeGet", || {
        agent
            .post(&url)
            .set("Content-Type", "application/vnd.com.apple.me.ubchunk+protobuf")
            .set("Accept", "application/vnd.com.apple.me.ubchunk+protobuf")
            .set("X-Apple-Request-UUID", &random_uuid_v4())
            .set("X-Apple-mme-dsid", mmcs_owner)
            .set("X-Apple-mmcs-Proto-Version", "5.0")
            .set("X-Apple-mmcs-Plist-Version", "v1.0")
            .set(
                "X-Apple-mmcs-Plist-Sha256",
                "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
            )
            .set("X-MMe-Client-Info", &cfg.mme_client_info)
            .set(
                "X-Apple-mmcs-DataClass",
                "com.apple.Dataclass.Messenger",
            )
            .set("X-Apple-mmcs-Auth", &auth_header)
            .set("Accept-Language", "en-us")
            .set("User-Agent", &cfg.user_agent)
            .send_bytes(&body)
    })?;

    let raw = read_bounded(resp, MAX_MMCS_META_BYTES)?;
    let parsed = mmcs_proto::AuthorizeGetResponse::decode(raw.as_slice())
        .map_err(|e| IMessageError::Protocol(format!("MMCS AuthorizeGetResponse decode: {e}")))?;
    if let Some(err) = &parsed.error {
        let reason = err
            .detail
            .as_ref()
            .map(|d| d.reason.as_str())
            .unwrap_or("unknown");
        return Err(IMessageError::Protocol(format!(
            "MMCS authorizeGet error: {reason}"
        )));
    }
    Ok(parsed)
}

/// Allowlist of HTTP request headers forwarded from an MMCS `AuthorizeGetResponse`
/// container descriptor on container `GET` requests.
///
/// Enforces ASCII alphanumeric + `-` token syntax, explicitly rejects
/// hop-by-hop, ambient-auth, and forwarding headers, and permits standard safe
/// GET headers plus Apple and cloud-storage (`x-apple-*`, `x-mme-*`, `x-amz-*`,
/// `x-goog-*`, `x-ms-*`) container authentication headers.
fn is_allowed_container_get_header(name: &str) -> bool {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "cookie"
            | "set-cookie"
            | "host"
            | "forwarded"
            | "via"
            | "origin"
            | "referer"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "expect"
    ) || lower.starts_with("proxy-")
        || lower.starts_with("x-forwarded-")
    {
        return false;
    }
    if matches!(
        lower.as_str(),
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "authorization"
            | "cache-control"
            | "content-md5"
            | "content-type"
            | "date"
            | "if-match"
            | "if-modified-since"
            | "if-none-match"
            | "if-range"
            | "if-unmodified-since"
            | "range"
            | "x-dsid"
    ) {
        return true;
    }
    ["x-apple-", "x-mme-", "x-amz-", "x-goog-", "x-ms-"]
        .iter()
        .any(|prefix| lower.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty()))
}

/// Bounded LRU cache for MMCS chunk containers during attachment assembly.
/// Caps both concurrent container count and total retained bytes.
struct BoundedContainerCache {
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    entries: std::collections::VecDeque<(usize, Vec<u8>)>,
}

impl BoundedContainerCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes,
            total_bytes: 0,
            entries: std::collections::VecDeque::new(),
        }
    }

    fn get_or_fetch<F>(&mut self, cidx: usize, fetch: F) -> Result<&[u8]>
    where
        F: FnOnce() -> Result<Vec<u8>>,
    {
        if let Some(pos) = self.entries.iter().position(|(idx, _)| *idx == cidx) {
            if let Some(entry) = self.entries.remove(pos) {
                self.entries.push_back(entry);
            }
            return Ok(self.entries.back().expect("just pushed").1.as_slice());
        }

        let bytes = fetch()?;
        let new_len = bytes.len();
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(new_len) > self.max_bytes)
        {
            if let Some((_, evicted)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(new_len);
        self.entries.push_back((cidx, bytes));
        Ok(self.entries.back().expect("just pushed").1.as_slice())
    }
}

fn fetch_container_bytes(
    agent: &ureq::Agent,
    container: &mmcs_proto::Container,
    user_agent: Option<&str>,
    allow_insecure_http: bool,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let http_req = container
        .request
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS container missing HttpRequest".into()))?;
    let url = build_container_url(http_req, allow_insecure_http)?;
    if !http_req.method.is_empty() && !http_req.method.eq_ignore_ascii_case("GET") {
        log::warn!(
            "MMCS container requested non-GET method {:?}; forcing GET",
            http_req.method
        );
    }
    let mut forwarded_headers: Vec<(&str, &str)> = Vec::with_capacity(http_req.headers.len());
    for h in &http_req.headers {
        if !is_allowed_container_get_header(&h.name) {
            log::warn!("MMCS container GET: dropped disallowed header {:?}", h.name);
        } else if h.value.chars().any(|c| c.is_control()) {
            log::warn!(
                "MMCS container GET: dropped header {:?} containing control characters",
                h.name
            );
        } else {
            forwarded_headers.push((h.name.as_str(), h.value.as_str()));
        }
    }
    let resp = call_with_retry("MMCS container GET", || {
        // Always force GET regardless of response-supplied HttpRequest.method.
        let mut req = agent.get(&url);
        if let Some(ua) = user_agent {
            req = req.set("User-Agent", ua);
        }
        for &(name, value) in &forwarded_headers {
            req = req.set(name, value);
        }
        if !container.auth_part1.is_empty() || !container.auth_part2.is_empty() {
            let auth = if container.auth_part2.is_empty() {
                container.auth_part1.clone()
            } else {
                format!("{} {}", container.auth_part1, container.auth_part2)
            };
            if !auth.chars().any(|c| c.is_control()) {
                req = req.set("X-Apple-mmcs-Auth", &auth);
            }
        }
        req.call()
    })?;
    read_bounded(resp, max_bytes)
}

fn slice_container_chunk<'a>(
    container_bytes: &'a [u8],
    chunk: &mmcs_proto::container::ChunkWrapper,
) -> Result<&'a [u8]> {
    let (offset, size) = if let Some(enc) = &chunk.encryption {
        (enc.offset as usize, enc.size as usize)
    } else if let Some(meta) = &chunk.meta {
        (
            usize::try_from(meta.offset)
                .map_err(|_| IMessageError::Protocol("MMCS chunk offset overflow".into()))?,
            usize::try_from(meta.size)
                .map_err(|_| IMessageError::Protocol("MMCS chunk size overflow".into()))?,
        )
    } else {
        return Err(IMessageError::Protocol(
            "MMCS chunk wrapper missing metadata".into(),
        ));
    };
    let end = offset
        .checked_add(size)
        .ok_or_else(|| IMessageError::Protocol("MMCS chunk slice overflow".into()))?;
    if end > container_bytes.len() {
        return Err(IMessageError::Protocol(format!(
            "MMCS chunk slice {offset}..{end} out of bounds (container {} bytes)",
            container_bytes.len()
        )));
    }
    Ok(&container_bytes[offset..end])
}

/// Download raw bytes from a direct pre-authorized MMCS V1 URL without decrypting,
/// enforcing `max_bytes` on the actual streamed response body.
pub fn download_raw_v1_direct_bounded(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let limit = max_bytes.min(MAX_MMCS_DOWNLOAD_BYTES);
    validate_apple_mmcs_url(url, cfg.allow_insecure_http)?;
    let sig_hex = hex::encode_upper(signature);
    let auth_header = format!("{sig_hex} {mmcs_owner} {auth_token}");
    let resp = call_with_retry("MMCS V1 direct GET", || {
        agent
            .get(url)
            .set("X-Apple-Request-UUID", &random_uuid_v4())
            .set("X-Apple-mmcs-Proto-Version", "4.0")
            .set("X-MMe-Client-Info", &cfg.mme_client_info)
            .set(
                "X-Apple-mmcs-DataClass",
                "com.apple.Dataclass.Messenger",
            )
            .set("X-Apple-mmcs-Auth", &auth_header)
            .set("User-Agent", &cfg.user_agent)
            .call()
    })?;
    read_bounded(resp, limit)
}

/// Download raw bytes from a direct pre-authorized MMCS V1 URL without decrypting.
pub fn download_raw_v1_direct(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
) -> Result<Vec<u8>> {
    download_raw_v1_direct_bounded(
        agent,
        cfg,
        url,
        mmcs_owner,
        signature,
        auth_token,
        MAX_MMCS_DOWNLOAD_BYTES,
    )
}

/// Download a direct pre-authorized MMCS V1 URL and decrypt with AES-256-CTR (zero IV).
pub fn download_v1_direct(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_v1_direct(agent, cfg, url, mmcs_owner, signature, auth_token)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and assemble raw MMCS V1 bytes from an already-decoded
/// [`mmcs_proto::AuthorizeGetResponse`] without applying AES-256-CTR decryption,
/// enforcing `max_bytes` on both container fetches and assembled bytes.
pub fn download_raw_attachment_from_response_bounded(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let limit = max_bytes.min(MAX_MMCS_DOWNLOAD_BYTES);
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS AuthorizeGetResponse missing body".into()))?;
    let refs = body
        .references
        .first()
        .ok_or_else(|| IMessageError::Protocol("MMCS AuthorizeGetResponse has no references".into()))?;

    let mut container_cache = BoundedContainerCache::new(
        MAX_CONTAINER_CACHE_ENTRIES,
        MAX_CONTAINER_CACHE_BYTES.min(limit.max(MAX_CONTAINER_CACHE_BYTES / 8)),
    );
    let mut assembled = Vec::new();
    for cref in &refs.chunk_references {
        let cidx = cref.container_index as usize;
        let kidx = cref.chunk_index as usize;
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS container_index {cidx} out of range"))
        })?;
        let container_bytes = container_cache.get_or_fetch(cidx, || {
            fetch_container_bytes(
                agent,
                container,
                Some(&cfg.user_agent),
                cfg.allow_insecure_http,
                limit,
            )
        })?;
        let chunk_wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS chunk_index {kidx} out of range"))
        })?;
        let raw_chunk = slice_container_chunk(container_bytes, chunk_wrapper)?;
        if assembled.len().saturating_add(raw_chunk.len()) > limit {
            return Err(IMessageError::Protocol(format!(
                "MMCS V1 assembled attachment exceeds size limit of {limit} bytes"
            )));
        }
        assembled.extend_from_slice(raw_chunk);
    }

    Ok(assembled)
}

/// Download and assemble raw MMCS V1 bytes from an already-decoded
/// [`mmcs_proto::AuthorizeGetResponse`] without applying AES-256-CTR decryption.
pub fn download_raw_attachment_from_response(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
) -> Result<Vec<u8>> {
    download_raw_attachment_from_response_bounded(agent, cfg, auth_resp, MAX_MMCS_DOWNLOAD_BYTES)
}

/// Download and decrypt a V1 MMCS attachment from an already-decoded
/// [`mmcs_proto::AuthorizeGetResponse`].
pub fn download_attachment_from_response(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_attachment_from_response(agent, cfg, auth_resp)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and assemble raw iMessage V1 MMCS bytes (`AuthorizeGet` + chunk assembly,
/// falling back to direct GET) without applying AES-256-CTR decryption, enforcing
/// `max_bytes` on the actual streamed response body.
pub fn download_raw_attachment_bounded(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let limit = max_bytes.min(MAX_MMCS_DOWNLOAD_BYTES);
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    let auth_resp = match authorize_get(agent, cfg, mmcs_url, mmcs_owner, signature, auth_token, 81)
    {
        Ok(r) => r,
        Err(_) => {
            return download_raw_v1_direct_bounded(
                agent, cfg, mmcs_url, mmcs_owner, signature, auth_token, limit,
            );
        }
    };
    download_raw_attachment_from_response_bounded(agent, cfg, &auth_resp, limit)
}

/// Download and assemble raw iMessage V1 MMCS bytes (`AuthorizeGet` + chunk assembly,
/// falling back to direct GET) without applying AES-256-CTR decryption.
pub fn download_raw_attachment(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
) -> Result<Vec<u8>> {
    download_raw_attachment_bounded(
        agent,
        cfg,
        mmcs_url,
        mmcs_owner,
        signature,
        auth_token,
        MAX_MMCS_DOWNLOAD_BYTES,
    )
}

/// Download and decrypt an iMessage V1 MMCS attachment with an explicit streamed byte cap.
pub fn download_attachment_bounded(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    decryption_key: &[u8; 32],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_attachment_bounded(
        agent,
        cfg,
        mmcs_url,
        mmcs_owner,
        signature,
        auth_token,
        max_bytes,
    )?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and decrypt an iMessage V1 MMCS attachment (`AuthorizeGet` + chunk assembly
/// + AES-256-CTR with zero IV; falls back to direct GET when `mmcs_url` is a pre-authorized
/// object URL).
pub fn download_attachment(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_attachment(agent, cfg, mmcs_url, mmcs_owner, signature, auth_token)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and decrypt an MMCS V2 attachment using its encrypted chunk manifest
/// (`PCSMMCS2` AES-SIV + per-chunk `signature-key` HKDF + 40-byte chunk-ID HMAC IV
/// + mandatory MAC verification).
pub fn download_asset_v2(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    file_signature: &[u8],
    auth_token: &str,
    manifest_key: &[u8],
) -> Result<Vec<u8>> {
    let auth_resp =
        authorize_get(agent, cfg, mmcs_url, mmcs_owner, file_signature, auth_token, 81)?;
    decrypt_v2_from_response(
        agent,
        manifest_key,
        &auth_resp,
        Some(file_signature),
        Some(&cfg.user_agent),
        cfg.allow_insecure_http,
    )
}

/// Decrypt an MMCS V2 (`PCSMMCS2`) attachment from an already-fetched [`mmcs_proto::AuthorizeGetResponse`].
pub fn decrypt_v2_from_response(
    agent: &ureq::Agent,
    manifest_key: &[u8],
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    file_signature: Option<&[u8]>,
    user_agent: Option<&str>,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 AuthorizeGetResponse missing body".into()))?;
    let refs = file_signature
        .and_then(|sig| body.references.iter().find(|r| r.file_checksum == sig))
        .or_else(|| body.references.first())
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 response missing chunk references".into()))?;

    let mut container_cache = BoundedContainerCache::new(
        MAX_CONTAINER_CACHE_ENTRIES,
        MAX_CONTAINER_CACHE_BYTES,
    );

    let mut load_chunk = |cidx: usize,
                          kidx: usize|
     -> Result<(Vec<u8>, mmcs_proto::container::ChunkWrapper)> {
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS V2 container_index {cidx} out of range"))
        })?;
        let container_bytes = container_cache.get_or_fetch(cidx, || {
            fetch_container_bytes(
                agent,
                container,
                user_agent,
                allow_insecure_http,
                MAX_MMCS_DOWNLOAD_BYTES,
            )
        })?;
        let wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS V2 chunk_index {kidx} out of range"))
        })?;
        let bytes = slice_container_chunk(container_bytes, wrapper)?;
        Ok((bytes.to_vec(), wrapper.clone()))
    };

    // 1. Fetch and decrypt V2 manifest chunk.
    let manifest_ref = refs.manifest_reference.as_ref().ok_or_else(|| {
        IMessageError::Protocol("MMCS V2 response missing manifest_reference".into())
    })?;
    let (enc_manifest, _) = load_chunk(
        manifest_ref.container_index as usize,
        manifest_ref.chunk_index as usize,
    )?;
    let manifest_chunk = decrypt_v2_manifest(manifest_key, &enc_manifest)?;
    let manifest_item = manifest_chunk
        .item
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 manifest missing item".into()))?;

    if manifest_item.chunks.len() != refs.chunk_references.len() {
        return Err(IMessageError::Protocol(format!(
            "MMCS V2 manifest chunk count {} != reference count {}",
            manifest_item.chunks.len(),
            refs.chunk_references.len()
        )));
    }

    // 2. Fetch, decrypt, and MAC-verify every chunk.
    let mut plaintext = Vec::new();
    for (entry, cref) in manifest_item.chunks.iter().zip(refs.chunk_references.iter()) {
        let (ct_chunk, wrapper) = load_chunk(cref.container_index as usize, cref.chunk_index as usize)?;
        let chunk_id = wrapper
            .meta
            .as_ref()
            .map(|m| m.checksum.as_slice())
            .unwrap_or(&[]);
        let orig_len = if entry.chunk_len.len() >= 4 {
            Some(u32::from_le_bytes(entry.chunk_len[..4].try_into().unwrap()))
        } else {
            None
        };
        let pt_chunk = decrypt_v2_chunk_with_len(&entry.key, chunk_id, &ct_chunk, orig_len)?;
        if plaintext.len().saturating_add(pt_chunk.len()) > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "MMCS V2 assembled attachment exceeds size limit".into(),
            ));
        }
        plaintext.extend_from_slice(&pt_chunk);
    }

    Ok(plaintext)
}

fn decrypt_record_asset_containers_with_clear_key(
    agent: &ureq::Agent,
    clear_asset_key: &[u8; 16],
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    file_signature: Option<&[u8]>,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("CloudKit asset response missing body".into()))?;
    let refs = match file_signature {
        Some(sig) if !sig.is_empty() => body
            .references
            .iter()
            .find(|r| r.file_checksum == sig)
            .ok_or_else(|| {
                IMessageError::Protocol(format!(
                    "CloudKit asset response missing reference matching requested file_signature ({})",
                    hex::encode(sig)
                ))
            })?,
        _ => body.references.first().ok_or_else(|| {
            IMessageError::Protocol("CloudKit asset response missing references".into())
        })?,
    };

    let mut container_cache = BoundedContainerCache::new(
        MAX_CONTAINER_CACHE_ENTRIES,
        MAX_CONTAINER_CACHE_BYTES,
    );
    let mut out = Vec::new();
    for cref in &refs.chunk_references {
        let cidx = cref.container_index as usize;
        let kidx = cref.chunk_index as usize;
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("CloudKit asset container_index {cidx} out of range"))
        })?;
        let container_bytes = container_cache.get_or_fetch(cidx, || {
            fetch_container_bytes(
                agent,
                container,
                None,
                allow_insecure_http,
                MAX_MMCS_DOWNLOAD_BYTES,
            )
        })?;
        let wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("CloudKit asset chunk_index {kidx} out of range"))
        })?;
        let ct_chunk = slice_container_chunk(container_bytes, wrapper)?;
        let enc_key_bytes = wrapper
            .meta
            .as_ref()
            .and_then(|m| m.encryption_key.as_deref())
            .ok_or_else(|| {
                IMessageError::Crypto("CloudKit asset chunk missing encryption_key".into())
            })?;
        let chunk_key = unwrap_chunk_key(clear_asset_key, enc_key_bytes)?;
        let pt_chunk = decrypt_aes128_cfb_zero_iv(&chunk_key, ct_chunk);
        if out.len().saturating_add(pt_chunk.len()) > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "CloudKit record asset exceeds download size limit".into(),
            ));
        }
        out.extend_from_slice(&pt_chunk);
    }
    Ok(out)
}

/// Decrypt a CloudKit record's asset from an already-fetched [`mmcs_proto::AuthorizeGetResponse`]
/// and `asset.protection_info` using `record_key` -> `clearAssetKey` -> chunk key -> AES-128-CFB.
pub fn decrypt_record_asset_containers(
    agent: &ureq::Agent,
    record_key: &[u8],
    asset_protection_info: &[u8],
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let clear_asset_key = unwrap_asset_key(record_key, asset_protection_info)?;
    decrypt_record_asset_containers_with_clear_key(
        agent,
        &clear_asset_key,
        auth_resp,
        None,
        allow_insecure_http,
    )
}

/// Preferred CloudKit attachment asset field order when `field_name` is `None`.
/// Ensures Live Photo records containing both `avid` (`.mov`) and `lqa` (photo)
/// select `lqa` rather than `avid`.
const PREFERRED_ASSET_FIELDS: &[&str] = &["lqa", "a", "enc", "asset"];

fn select_record_asset<'a>(
    record: &'a crate::cloudkit_proto::Record,
    field_name: Option<&str>,
) -> Option<(String, &'a crate::cloudkit_proto::Asset)> {
    let mut candidates: Vec<(String, &'a crate::cloudkit_proto::Asset)> = Vec::new();
    for field in &record.record_field {
        let fname = field
            .identifier
            .as_ref()
            .and_then(|id| id.name.as_deref())
            .unwrap_or("");
        if let Some(target) = field_name {
            if fname != target {
                continue;
            }
        }
        let Some(val) = &field.value else { continue };
        if let Some(asset) = &val.asset_value {
            candidates.push((fname.to_string(), asset));
        } else if let Some(pkg) = &val.package_value {
            if let Some(asset) = pkg.sections.first().or(pkg.manifest.as_ref()) {
                candidates.push((fname.to_string(), asset));
            }
        }
    }
    if field_name.is_some() {
        return candidates.into_iter().next();
    }
    for &preferred in PREFERRED_ASSET_FIELDS {
        if let Some(found) = candidates.iter().find(|(name, _)| name == preferred) {
            return Some(found.clone());
        }
    }
    candidates.into_iter().next()
}

/// Fetch a CloudKit record with downloadable asset metadata, unwrap its
/// `asset.protection_info` under `record_key`, download its MMCS chunks, and
/// return `(field_name, decrypted_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn download_record_asset(
    agent: &ureq::Agent,
    ck: &crate::cloudkit::CloudKitClient,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    record_key: &[u8],
    zone_name: &str,
    owner_id: &str,
    record_name: &str,
    field_name: Option<&str>,
) -> Result<(String, Vec<u8>)> {
    download_record_asset_with_keys(
        agent,
        ck,
        anisette,
        &[record_key.to_vec()],
        zone_name,
        owner_id,
        record_name,
        field_name,
    )
}

/// Fetch a CloudKit record with downloadable asset metadata, unwrap its
/// `asset.protection_info` against any candidate key in `record_keys` (supporting
/// rotated PCS zone/template/record keys), download its MMCS chunks with bounded
/// retries and size enforcement, and return `(field_name, decrypted_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn download_record_asset_with_keys(
    agent: &ureq::Agent,
    ck: &crate::cloudkit::CloudKitClient,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    record_keys: &[Vec<u8>],
    zone_name: &str,
    owner_id: &str,
    record_name: &str,
    field_name: Option<&str>,
) -> Result<(String, Vec<u8>)> {
    let (record, bundled) =
        ck.fetch_record_with_assets(anisette, zone_name, owner_id, record_name, true)?;

    let (actual_field, asset) = select_record_asset(&record, field_name).ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} in zone {zone_name} has no matching asset field"
        ))
    })?;

    // Inline unencrypted or pre-fetched data if present (still bounded by MAX_MMCS_DOWNLOAD_BYTES).
    if let Some(inline) = asset.data.as_deref().filter(|d| !d.is_empty()) {
        if inline.len() > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "CloudKit inline asset exceeds download size limit".into(),
            ));
        }
        return Ok((actual_field, inline.to_vec()));
    }

    let asset_pi = asset
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.as_deref());

    // Locate bundled AuthorizeGetResponse (preferred) or inline `download_request`.
    let bundled_auth_resp: Option<mmcs_proto::AuthorizeGetResponse> = asset
        .bundled_request_id
        .as_deref()
        .and_then(|bid| {
            bundled
                .iter()
                .find(|r| r.asset_id.as_deref() == Some(bid))
                .and_then(|r| r.body.as_deref())
                .and_then(|b| mmcs_proto::AuthorizeGetResponse::decode(b).ok())
        })
        .or_else(|| {
            asset
                .download_request
                .as_deref()
                .filter(|d| !d.is_empty())
                .and_then(|d| mmcs_proto::AuthorizeGetResponse::decode(d).ok())
        })
        .filter(|r| r.body.is_some());

    let auth_resp = if let Some(resp) = bundled_auth_resp {
        Some(resp)
    } else if let Some(base_url) = asset
        .download_base_url
        .as_deref()
        .or(asset.content_base_url.as_deref())
    {
        validate_apple_mmcs_url(base_url, false)?;
        let sig = asset.signature.as_deref().unwrap_or(&[]);
        let owner = asset.owner.as_deref().unwrap_or(owner_id);
        let token = asset.download_token.as_deref().unwrap_or("");
        if asset_pi.is_some() {
            let cfg = crate::mmcs_upload::MmcsConfig {
                mme_client_info: "<MacBookPro18,1> <macOS;15.0;24A335> <com.apple.cloudkit.CloudKitDaemon/2100 (com.apple.cloudd/2100)>".into(),
                user_agent: "CloudKitDaemon/2100".into(),
                mini_ua: "CloudKitDaemon/2100".into(),
                allow_insecure_http: false,
            };
            Some(authorize_get(agent, &cfg, base_url, owner, sig, token, 81)?)
        } else {
            let resp = call_with_retry("CloudKit asset GET", || {
                let mut req = agent.get(base_url);
                if !token.is_empty() && !sig.is_empty() {
                    let auth = format!("{} {}", hex::encode(sig), token);
                    req = req.set("X-Apple-mmcs-Auth", &auth);
                }
                req.call()
            })?;
            let bytes = read_bounded(resp, MAX_MMCS_DOWNLOAD_BYTES)?;
            return Ok((actual_field, bytes));
        }
    } else {
        None
    };

    let auth_resp = auth_resp.ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} asset {actual_field} has no bundled response or download URL"
        ))
    })?;

    let pi = asset_pi.ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} asset {actual_field} missing protection_info"
        ))
    })?;

    let has_v2_manifest = auth_resp
        .body
        .as_ref()
        .and_then(|b| {
            let sig = asset.signature.as_deref();
            sig.and_then(|s| b.references.iter().find(|r| r.file_checksum == s))
                .or_else(|| b.references.first())
        })
        .is_some_and(|r| r.manifest_reference.is_some());

    if pi.len() == 24 && !has_v2_manifest {
        let clear_asset_key = unwrap_asset_key_with_keys(record_keys, pi)?;
        let pt = decrypt_record_asset_containers_with_clear_key(
            agent,
            &clear_asset_key,
            &auth_resp,
            asset.signature.as_deref(),
            false,
        )?;
        return Ok((actual_field, pt));
    }

    // Unwrap 32-byte PCSMMCS2 manifest key (raw 32 B, or 62 B PCS v3 with CKDWrappingContext AAD).
    let clear_key = if pi.len() == 32 {
        Zeroizing::new(pi.to_vec())
    } else {
        let fsig = asset
            .signature
            .as_deref()
            .ok_or_else(|| IMessageError::CloudKit("asset missing signature for AAD".into()))?;
        let rsig = asset.reference_signature.as_deref().ok_or_else(|| {
            IMessageError::CloudKit("asset missing reference_signature for AAD".into())
        })?;
        Zeroizing::new(pcs::unwrap_asset_key_with_keys(
            record_keys,
            zone_name,
            record_name,
            &actual_field,
            fsig,
            rsig,
            pi,
        )?)
    };

    if has_v2_manifest {
        let pt = decrypt_v2_from_response(
            agent,
            &clear_key,
            &auth_resp,
            asset.signature.as_deref(),
            Some("CloudKitDaemon/2100"),
            false,
        )?;
        return Ok((actual_field, pt));
    }

    if clear_key.len() == 16 {
        let mut ck16 = Zeroizing::new([0u8; 16]);
        ck16.copy_from_slice(&clear_key);
        let out = decrypt_record_asset_containers_with_clear_key(
            agent,
            &ck16,
            &auth_resp,
            asset.signature.as_deref(),
            false,
        )?;
        return Ok((actual_field, out));
    }

    Err(IMessageError::Crypto(format!(
        "unsupported CloudKit asset key length {} without V2 manifest",
        clear_key.len()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_url_validation_rejects_ssrf_and_injections() {
        // Valid Apple MMCS hosts & URLs
        assert!(validate_apple_mmcs_host("p42-content.icloud.com").is_ok());
        assert!(validate_apple_mmcs_host("cvws.icloud-content.com").is_ok());
        assert!(validate_apple_mmcs_host("gateway.icloud.com").is_ok());
        assert!(validate_apple_mmcs_host("p1-assets.apple-cloudkit.com").is_ok());
        assert!(validate_apple_mmcs_url("https://p42-content.icloud.com/12345/authorizeGet", false).is_ok());

        // Host injection / SSRF vectors must be rejected
        for bad_host in [
            "",
            "evil.com",
            "icloud.com.evil.com",
            "evilicloud.com",
            "127.0.0.1",
            "169.254.169.254",
            "p42-content.icloud.com:443",
            "p42-content.icloud.com?foo=1",
            "p42-content.icloud.com#frag",
            "p42-content.icloud.com\r\nX-Inject: 1",
            "p42-content.icloud.com\\evil",
            "user@p42-content.icloud.com",
            ".icloud.com",
            "p42..icloud.com",
        ] {
            assert!(
                validate_apple_mmcs_host(bad_host).is_err(),
                "host should be rejected: {bad_host:?}"
            );
        }

        // URL vectors must be rejected
        for bad_url in [
            "http://p42-content.icloud.com/path",
            "https://evil.com/path",
            "https://169.254.169.254/latest/meta-data",
            "https://p42-content.icloud.com:8443/path",
            "https://p42-content.icloud.com/path#frag",
            "https://p42-content.icloud.com/path\r\nEvil: 1",
            "https://p42-content.icloud.com\\@evil.com/path",
            "https://user@p42-content.icloud.com/path",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_apple_mmcs_url(bad_url, false).is_err(),
                "url should be rejected: {bad_url:?}"
            );
        }

        // Loopback HTTP allowed ONLY when allow_insecure_http is true
        assert!(validate_apple_mmcs_url("http://127.0.0.1:18080/test", false).is_err());
        assert!(validate_apple_mmcs_url("http://127.0.0.1:18080/test", true).is_ok());
        assert!(validate_apple_mmcs_url("http://evil.com/test", true).is_err());
    }

    #[test]
    fn aes256_ctr_nist_sp800_38a_vector() {
        // NIST SP 800-38A Appendix F.5.5 CTR-AES256.Encrypt
        let key: [u8; 32] = hex::decode(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let iv: [u8; 16] = hex::decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
            .unwrap()
            .try_into()
            .unwrap();
        let pt = hex::decode(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        )
        .unwrap();
        let expected_ct = hex::decode(
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5\
             2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
        )
        .unwrap();

        let ct = aes256_ctr_crypt(&key, &iv, &pt);
        assert_eq!(ct, expected_ct);
        let dec = aes256_ctr_crypt(&key, &iv, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn aes128_cfb_nist_sp800_38a_zero_iv_and_roundtrip() {
        let key = [0x2bu8; 16];
        let pt = b"CloudKit record asset chunk payload spanning multiple 16-byte AES blocks!";
        let ct = encrypt_aes128_cfb_zero_iv(&key, pt);
        assert_ne!(ct, pt);
        let dec = decrypt_aes128_cfb_zero_iv(&key, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn v2_manifest_and_chunk_crypto_roundtrip_and_mac_enforcement() {
        let manifest_key = [0x5au8; 32];
        let mut chunk_key = [0u8; 33];
        chunk_key[0] = 0x04;
        chunk_key[1..33].copy_from_slice(&[0x91u8; 32]);

        let chunk_pt = b"MMCS V2 encrypted chunk payload with full HMAC authentication";
        let (chunk_ct, chunk_id) = encrypt_v2_chunk(&chunk_key, chunk_pt).unwrap();
        assert_ne!(chunk_ct, chunk_pt);
        assert_eq!(
            u32::from_le_bytes(chunk_id[32..36].try_into().unwrap()) as usize,
            chunk_pt.len()
        );

        let manifest = mmcs_proto::V2ManifestChunk {
            item: Some(mmcs_proto::V2ManifestItem {
                chunks: vec![mmcs_proto::V2ManifestChunkEntry {
                    key: chunk_key.to_vec(),
                    chunk_len: (chunk_pt.len() as u32).to_le_bytes().to_vec(),
                }],
                checksum: Sha256::digest(chunk_pt).to_vec(),
            }),
        };
        let enc_manifest = encrypt_v2_manifest(&manifest_key, &manifest).unwrap();
        let dec_manifest = decrypt_v2_manifest(&manifest_key, &enc_manifest).unwrap();
        assert_eq!(dec_manifest, manifest);

        // Wrong manifest key must fail
        assert!(decrypt_v2_manifest(&[0x5bu8; 32], &enc_manifest).is_err());

        // Chunk decryption succeeds with valid chunk_id
        let dec_pt = decrypt_v2_chunk(&chunk_key, &chunk_id, &chunk_ct).unwrap();
        assert_eq!(dec_pt, chunk_pt);

        // Tampered ciphertext MUST fail mandatory full MAC verification
        let mut bad_ct = chunk_ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt_v2_chunk(&chunk_key, &chunk_id, &bad_ct).is_err());

        // Tampered MAC byte in chunk_id MUST fail
        let mut bad_id = chunk_id;
        bad_id[15] ^= 0x80;
        assert!(decrypt_v2_chunk(&chunk_key, &bad_id, &chunk_ct).is_err());

        // Wrong chunk key prefix fails
        let mut bad_key = chunk_key;
        bad_key[0] = 0x03;
        assert!(decrypt_v2_chunk(&bad_key, &chunk_id, &chunk_ct).is_err());

        // Apple PCSMMCS2 21-byte truncated (0x04 || 20B) and 33-byte (0x84 || 32B) chunk IDs
        let mut id21 = vec![0x04u8];
        id21.extend_from_slice(&chunk_id[0..20]);
        let mut id33 = vec![0x84u8];
        id33.extend_from_slice(&chunk_id[0..32]);
        assert_eq!(decrypt_v2_chunk(&chunk_key, &id33, &chunk_ct).unwrap(), chunk_pt);
        // 21-byte ID changes iv input (bytes 20..32 zeroed), so encrypt with 21B-compatible id40:
        let okm = pcs::hkdf_sha256(None, &chunk_key[1..33], b"signature-key", 96);
        let pt_hash = Sha256::digest(chunk_pt);
        let mut sm = <HmacSha256 as Mac>::new_from_slice(&okm[0..32]).unwrap();
        sm.update(&pt_hash);
        let full_mac = sm.finalize().into_bytes();
        let mut id21_wire = vec![0x04u8];
        id21_wire.extend_from_slice(&full_mac[..20]);
        let mut id40_trunc = [0u8; 40];
        id40_trunc[..20].copy_from_slice(&full_mac[..20]);
        id40_trunc[32..36].copy_from_slice(&(chunk_pt.len() as u32).to_le_bytes());
        let mut im = <HmacSha256 as Mac>::new_from_slice(&okm[32..64]).unwrap();
        im.update(&id40_trunc);
        let iv: [u8; 16] = im.finalize().into_bytes()[..16].try_into().unwrap();
        let ctr_key: [u8; 32] = okm[64..96].try_into().unwrap();
        let ct21 = aes256_ctr_crypt(&ctr_key, &iv, chunk_pt);
        assert_eq!(decrypt_v2_chunk(&chunk_key, &id21_wire, &ct21).unwrap(), chunk_pt);
        // Untrusted sender-supplied URLs MUST reject arbitrary third-party S3/Azure/GCS hosts.
        assert!(validate_apple_mmcs_host("gcs-us-00003.content-storage-download.googleapis.com").is_err());
        assert!(validate_apple_mmcs_host("us-std-00001.s3.dualstack.us-east-1.amazonaws.com").is_err());
        assert!(validate_apple_mmcs_host("us-std-00001.s3.us-east-1.amazonaws.com").is_err());
        assert!(validate_apple_mmcs_host("applebucket.blob.core.windows.net").is_err());
        assert!(validate_apple_mmcs_host("evil.amazonaws.com").is_err());
        assert!(validate_apple_mmcs_host("s3.dualstack.us-east-1.amazonaws.com").is_err());

        // Apple-server-returned AuthorizeGetResponse container storage hosts remain permitted
        // strictly inside `validate_mmcs_container_host`.
        assert!(validate_mmcs_container_host("gcs-us-00003.content-storage-download.googleapis.com").is_ok());
        assert!(validate_mmcs_container_host("us-std-00001.s3.dualstack.us-east-1.amazonaws.com").is_ok());
        assert!(validate_mmcs_container_host("us-std-00001.s3.us-east-1.amazonaws.com").is_ok());
        assert!(validate_mmcs_container_host("applebucket.blob.core.windows.net").is_ok());
        assert!(validate_mmcs_container_host("evil.amazonaws.com").is_err());
        assert!(validate_mmcs_container_host("s3.dualstack.us-east-1.amazonaws.com").is_err());
    }

    #[test]
    fn cloudkit_record_asset_key_chain_roundtrip() {
        let record_key = [0x44u8; 16];
        let clear_asset_key = [0x77u8; 16];
        let chunk_key = [0x88u8; 16];

        // Wrap clearAssetKey under record_key via kdf_ctr_hmac("wrapping key wrap me") + AES-KW
        let wrap_key = pcs::derive_wrapping_key(&record_key);
        let asset_pi = pcs_zone::aes_key_wrap(&wrap_key[..], &clear_asset_key).unwrap();
        assert_eq!(asset_pi.len(), 24);

        // Wrap chunk_key under clearAssetKey with 0x02 prefix
        let mut wrapped_chunk_key = vec![0x02u8];
        wrapped_chunk_key
            .extend_from_slice(&pcs_zone::aes_key_wrap(&clear_asset_key, &chunk_key).unwrap());
        assert_eq!(wrapped_chunk_key.len(), 25);

        let pt = b"iCloud Messages CloudKit attachment binary content";
        let ct = encrypt_aes128_cfb_zero_iv(&chunk_key, pt);

        // Unwrap chain and decrypt
        let recovered_asset_key = unwrap_asset_key(&record_key, &asset_pi).unwrap();
        assert_eq!(&recovered_asset_key[..], &clear_asset_key);
        let recovered_chunk_key = unwrap_chunk_key(&recovered_asset_key, &wrapped_chunk_key).unwrap();
        assert_eq!(&recovered_chunk_key[..], &chunk_key);
        let dec = decrypt_aes128_cfb_zero_iv(&recovered_chunk_key, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn select_record_asset_prefers_lqa_over_avid() {
        use crate::cloudkit_proto as ckdp;
        let mk_field = |name: &str, data: &[u8]| ckdp::record::Field {
            identifier: Some(ckdp::record::field::Identifier {
                name: Some(name.to_string()),
            }),
            value: Some(ckdp::record::field::Value {
                asset_value: Some(ckdp::Asset {
                    data: Some(data.to_vec()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let rec = ckdp::Record {
            record_field: vec![
                mk_field("avid", b"mov-bytes"),
                mk_field("a", b"alt-bytes"),
                mk_field("lqa", b"jpeg-bytes"),
            ],
            ..Default::default()
        };
        let (fname, asset) = select_record_asset(&rec, None).unwrap();
        assert_eq!(fname, "lqa");
        assert_eq!(asset.data.as_deref(), Some(&b"jpeg-bytes"[..]));

        // Explicit field_name still wins when requested
        let (fname_explicit, _) = select_record_asset(&rec, Some("avid")).unwrap();
        assert_eq!(fname_explicit, "avid");

        // Falls back to `a` when `lqa` is absent
        let rec2 = ckdp::Record {
            record_field: vec![mk_field("avid", b"mov"), mk_field("a", b"photo")],
            ..Default::default()
        };
        let (fname2, _) = select_record_asset(&rec2, None).unwrap();
        assert_eq!(fname2, "a");
    }

    #[test]
    fn media_type_detection_and_resolution_all_formats() {
        // HEIC / JPEG / PNG / GIF / WebP / MP4 / MOV / CAF / M4A magic bytes
        let heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic";
        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF";
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR";
        let gif = b"GIF89a\x01\x00\x01\x00";
        let webp = b"RIFF\x20\x00\x00\x00WEBPVP8 ";
        let mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42";
        let mov = b"\x00\x00\x00\x14ftypqt  \x00\x00\x00\x00qt  ";
        let caf = b"caff\x00\x01\x00\x00desc";
        let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";

        assert_eq!(detect_media_type_from_bytes(heic), Some(MEDIA_HEIC));
        assert_eq!(detect_media_type_from_bytes(jpeg), Some(MEDIA_JPEG));
        assert_eq!(detect_media_type_from_bytes(png), Some(MEDIA_PNG));
        assert_eq!(detect_media_type_from_bytes(gif), Some(MEDIA_GIF));
        assert_eq!(detect_media_type_from_bytes(webp), Some(MEDIA_WEBP));
        assert_eq!(detect_media_type_from_bytes(mp4), Some(MEDIA_MP4));
        assert_eq!(detect_media_type_from_bytes(mov), Some(MEDIA_MOV));
        assert_eq!(detect_media_type_from_bytes(caf), Some(MEDIA_CAF));
        assert_eq!(detect_media_type_from_bytes(m4a), Some(MEDIA_M4A));

        // Extension, MIME, and UTI lookups
        assert_eq!(media_type_for_extension("Audio Message.CAF"), Some(MEDIA_CAF));
        assert_eq!(media_type_for_extension("voice-note.m4a"), Some(MEDIA_M4A));
        assert_eq!(media_type_for_extension("IMG_001.HEIC"), Some(MEDIA_HEIC));
        assert_eq!(media_type_for_mime("audio/x-m4a; codecs=mp4a"), Some(MEDIA_M4A));
        assert_eq!(media_type_for_mime("audio/x-caf"), Some(MEDIA_CAF));
        assert_eq!(media_type_for_uti("com.apple.quicktime-movie"), Some(MEDIA_MOV));
        assert_eq!(media_type_for_uti("public.mpeg-4-audio"), Some(MEDIA_M4A));

        // Disambiguates generic isom/mp42 voice notes when filename/MIME says .m4a
        assert_eq!(
            resolve_media_type(Some(mp4), Some("voice.m4a"), Some("audio/mp4"), None),
            Some(MEDIA_M4A)
        );
        // Short / malformed buffers return None without panicking
        assert_eq!(detect_media_type_from_bytes(b""), None);
        assert_eq!(detect_media_type_from_bytes(b"\x00\x00\x00\x02ftyp"), None);
        assert_eq!(detect_media_type_from_bytes(b"\xff\xff\xff\xffftypXXXX"), None);
    }

    #[test]
    fn malformed_v2_bounds_and_multi_key_asset_unwrap_safety() {
        // Forged V2 orig_len larger than ciphertext length must fail before resizing
        let mut chunk_key = [0u8; 33];
        chunk_key[0] = 0x04;
        chunk_key[1..33].copy_from_slice(&[0x55u8; 32]);
        let (ct, chunk_id) = encrypt_v2_chunk(&chunk_key, b"short").unwrap();
        assert!(decrypt_v2_chunk_with_len(&chunk_key, &chunk_id, &ct, Some(100_000_000)).is_err());

        // Truncated V2 manifest must fail cleanly
        assert!(decrypt_v2_manifest(&[0x11u8; 32], &[0x04; 20]).is_err());
        assert!(decrypt_v2_manifest(&[], &[0x04; 64]).is_err());

        // Multi-key CloudKit asset unwrap succeeds with non-first rotated record key
        let old_key = [0x10u8; 16];
        let active_key = [0x20u8; 16];
        let clear_asset = [0x33u8; 16];
        let wrap_key = pcs::derive_wrapping_key(&active_key);
        let asset_pi = pcs_zone::aes_key_wrap(&wrap_key[..], &clear_asset).unwrap();
        let recovered = unwrap_asset_key_with_keys(
            &[old_key.to_vec(), active_key.to_vec()],
            &asset_pi,
        )
        .unwrap();
        assert_eq!(&recovered[..], &clear_asset);
        assert!(unwrap_asset_key_with_keys(&[old_key.to_vec()], &asset_pi).is_err());
        assert!(unwrap_chunk_key(&clear_asset, b"bad").is_err());
    }

    #[test]
    fn retry_helper_recovers_from_503_and_does_not_retry_403() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        assert!(is_retryable_status(408));
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(503));
        assert!(!is_retryable_status(403));
        assert!(!is_retryable_status(404));
        assert_eq!(parse_retry_after(Some("999")), Some(Duration::from_secs(MMCS_MAX_RETRY_AFTER_SECS)));
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::from_secs(0)));

        // Spin up a loopback server: 1st request -> 503 Retry-After: 0, 2nd -> 200 OK;
        // `/deny` always returns 403 and must only be hit once.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let deny_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_srv = Arc::clone(&ok_hits);
        let deny_hits_srv = Arc::clone(&deny_hits);

        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.contains("/deny") {
                    deny_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                } else {
                    let hit = ok_hits_srv.fetch_add(1, Ordering::SeqCst);
                    if hit == 0 {
                        let _ = stream.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload",
                        );
                    }
                }
            }
        });

        let agent = ureq::AgentBuilder::new().redirects(0).build();
        let cfg = crate::mmcs_upload::MmcsConfig {
            allow_insecure_http: true,
            ..Default::default()
        };
        let bytes = download_raw_v1_direct(
            &agent,
            &cfg,
            &format!("http://{addr}/blob"),
            "OWNER",
            &[0x81; 21],
            "tok",
        )
        .unwrap();
        assert_eq!(bytes, b"payload");
        assert_eq!(ok_hits.load(Ordering::SeqCst), 2);

        assert!(download_raw_v1_direct(
            &agent,
            &cfg,
            &format!("http://{addr}/deny"),
            "OWNER",
            &[0x81; 21],
            "tok",
        )
        .is_err());
        assert_eq!(deny_hits.load(Ordering::SeqCst), 1);

        handle.join().unwrap();
    }

    #[test]
    fn avif_not_misclassified_as_heic_and_short_ftyp_box_rejected_and_sig_mismatch_fails_closed() {
        // AVIF with mif1 compatible brand must detect as AVIF, never HEIC.
        let avif_hdr = [
            0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p', b'a', b'v', b'i', b'f', 0, 0, 0, 0,
            b'm', b'i', b'f', b'1', b'm', b'i', b'a', b'f',
        ];
        assert_eq!(detect_media_type_from_bytes(&avif_hdr), Some(MEDIA_AVIF));

        // Malformed ftyp with box_size < 12 must not scan beyond box boundary.
        let bad_ftyp = [
            0x00, 0x00, 0x00, 0x04, b'f', b't', b'y', b'p', b'h', b'e', b'i', b'c', 0, 0, 0, 0,
        ];
        assert_eq!(detect_media_type_from_bytes(&bad_ftyp), None);

        // Requesting a non-matching file_signature must fail closed rather than falling back to first().
        let auth_resp = mmcs_proto::AuthorizeGetResponse {
            body: Some(mmcs_proto::authorize_get_response::Body {
                references: vec![mmcs_proto::authorize_get_response::body::ChunkReferences {
                    file_checksum: vec![0xAA; 21],
                    chunk_references: vec![],
                    ..Default::default()
                }],
                containers: vec![],
            }),
            ..Default::default()
        };
        let agent = ureq::AgentBuilder::new().build();
        let err = decrypt_record_asset_containers_with_clear_key(
            &agent,
            &[0x11; 16],
            &auth_resp,
            Some(&[0xBB; 21]),
            false,
        );
        assert!(err.is_err(), "mismatched file_signature must fail closed");
    }

    #[test]
    fn container_get_header_allowlist_covers_apple_and_cloud_headers_and_blocks_dangerous() {
        for allowed in [
            "Accept",
            "Accept-Encoding",
            "Accept-Language",
            "Authorization",
            "Cache-Control",
            "Content-MD5",
            "Content-Type",
            "Date",
            "If-Match",
            "If-Modified-Since",
            "If-None-Match",
            "If-Range",
            "If-Unmodified-Since",
            "Range",
            "X-DSID",
            "X-Apple-mmcs-Auth",
            "X-Apple-Request-Signature",
            "X-MMe-Client-Info",
            "X-Amz-Request-Payer",
            "X-Goog-Api-Version",
            "X-Ms-Client-Request-Id",
        ] {
            assert!(
                is_allowed_container_get_header(allowed),
                "expected container GET header to be allowed: {allowed:?}"
            );
        }

        for blocked in [
            "",
            "Cookie",
            "Set-Cookie",
            "Host",
            "Proxy-Authorization",
            "Proxy-Connection",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "Forwarded",
            "Via",
            "Origin",
            "Referer",
            "Connection",
            "Keep-Alive",
            "Transfer-Encoding",
            "TE",
            "Trailer",
            "Upgrade",
            "Content-Length",
            "Expect",
            "X-Evil-Header",
            "X-Apple-",
            "X-MMe-",
            "X-Amz-",
            "X-Goog-",
            "X-Ms-",
            "X-Apple-Bad Header",
            "X-Apple-Bad:Header",
            "X-Apple-Bad\r\nHeader",
        ] {
            assert!(
                !is_allowed_container_get_header(blocked),
                "expected container GET header to be blocked: {blocked:?}"
            );
        }
    }

    #[test]
    fn fetch_container_bytes_forces_get_and_enforces_header_allowlist_and_bounds() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_req = Arc::new(Mutex::new(String::new()));
        let cap_srv = Arc::clone(&captured_req);

        let srv = std::thread::spawn(move || {
            // Request 1: crafted DELETE + mixed headers -> must arrive as GET with only allowed headers.
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s1.read(&mut buf).unwrap_or(0);
            *cap_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s1.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
            );

            // Request 2: response exceeding max_bytes cap (no Content-Length, streamed).
            let (mut s2, _) = listener.accept().unwrap();
            let _ = s2.read(&mut buf);
            let _ = s2.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789ABCDEF");
        });

        let container = mmcs_proto::Container {
            request: Some(mmcs_proto::HttpRequest {
                domain: "127.0.0.1".into(),
                port: u32::from(addr.port()),
                method: "DELETE".into(),
                path: "/chunk-container".into(),
                scheme: "http".into(),
                headers: vec![
                    mmcs_proto::http_request::Header {
                        name: "Range".into(),
                        value: "bytes=0-9".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "Authorization".into(),
                        value: "AWS4-HMAC-SHA256 Credential=test".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Apple-mmcs-Auth".into(),
                        value: "sig-hex token-val".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Apple-Request-Signature".into(),
                        value: "sig-abc".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-MMe-Client-Info".into(),
                        value: "<MacBookPro18,1>".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Amz-Request-Payer".into(),
                        value: "requester".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Goog-Api-Version".into(),
                        value: "2".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Ms-Client-Request-Id".into(),
                        value: "req-123".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "Cookie".into(),
                        value: "session=stolen".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "Host".into(),
                        value: "evil.example".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "Proxy-Authorization".into(),
                        value: "Basic c3RvbGVu".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Evil-Header".into(),
                        value: "injected".into(),
                    },
                    mmcs_proto::http_request::Header {
                        name: "X-Forwarded-For".into(),
                        value: "127.0.0.1".into(),
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        let agent = ureq::AgentBuilder::new().redirects(0).build();
        let bytes = fetch_container_bytes(&agent, &container, Some("EnclaveTest/1.0"), true, 64)
            .unwrap();
        assert_eq!(bytes, b"0123456789");

        let raw_req = captured_req.lock().unwrap().clone();
        let first_line = raw_req.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("GET /chunk-container "),
            "fetch_container_bytes must force GET, got: {first_line:?}"
        );
        let lower_req = raw_req.to_ascii_lowercase();
        assert!(lower_req.contains("range: bytes=0-9"));
        assert!(lower_req.contains("authorization: aws4-hmac-sha256 credential=test"));
        assert!(lower_req.contains("x-apple-mmcs-auth: sig-hex token-val"));
        assert!(lower_req.contains("x-apple-request-signature: sig-abc"));
        assert!(lower_req.contains("x-mme-client-info: <macbookpro18,1>"));
        assert!(lower_req.contains("x-amz-request-payer: requester"));
        assert!(lower_req.contains("x-goog-api-version: 2"));
        assert!(lower_req.contains("x-ms-client-request-id: req-123"));
        assert!(!lower_req.contains("cookie:"));
        assert!(!lower_req.contains("evil.example"));
        assert!(!lower_req.contains("proxy-authorization:"));
        assert!(!lower_req.contains("x-evil-header:"));
        assert!(!lower_req.contains("x-forwarded-for:"));

        // Streamed response larger than max_bytes (8 bytes) MUST be rejected.
        let over_err = fetch_container_bytes(&agent, &container, None, true, 8)
            .expect_err("response exceeding max_bytes must fail");
        assert!(over_err.to_string().contains("exceeded limit"));

        srv.join().unwrap();
    }

    #[test]
    fn bounded_container_cache_enforces_entry_and_byte_limits() {
        let mut cache = BoundedContainerCache::new(2, 16);
        assert_eq!(cache.get_or_fetch(0, || Ok(vec![1u8; 8])).unwrap().len(), 8);
        assert_eq!(cache.get_or_fetch(1, || Ok(vec![2u8; 8])).unwrap().len(), 8);
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.total_bytes, 16);

        // Accessing 0 promotes it to MRU so inserting 2 evicts LRU entry 1.
        assert_eq!(cache.get_or_fetch(0, || unreachable!()).unwrap(), &[1u8; 8]);
        assert_eq!(cache.get_or_fetch(2, || Ok(vec![3u8; 8])).unwrap(), &[3u8; 8]);
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.total_bytes, 16);
        assert!(cache.entries.iter().any(|(idx, _)| *idx == 0));
        assert!(cache.entries.iter().any(|(idx, _)| *idx == 2));
        assert!(!cache.entries.iter().any(|(idx, _)| *idx == 1));

        // Byte-budget eviction: adding a 12-byte entry evicts until <= 16 bytes.
        assert_eq!(cache.get_or_fetch(3, || Ok(vec![4u8; 12])).unwrap().len(), 12);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.total_bytes, 12);
    }

    #[test]
    fn sender_mmcs_urls_reject_third_party_s3_and_azure_buckets() {
        for bad_url in [
            "https://attacker-bucket.s3.amazonaws.com/payload",
            "https://attacker-bucket.s3.us-east-1.amazonaws.com/payload",
            "https://us-std-00001.s3.dualstack.us-east-1.amazonaws.com/payload",
            "https://attacker.blob.core.windows.net/container/blob",
            "https://gcs-us-00003.content-storage-download.googleapis.com/obj",
        ] {
            assert!(
                validate_apple_mmcs_url(bad_url, false).is_err(),
                "sender-supplied third-party cloud URL must be rejected: {bad_url}"
            );
            assert!(!is_apple_owned_mmcs_url(bad_url));
        }
        assert!(is_apple_owned_mmcs_url("https://p42-content.icloud.com/obj"));
        assert!(is_apple_owned_mmcs_url("https://cvws.icloud-content.com/obj"));
    }

    #[test]
    fn voice_media_types_amr_ogg_and_opus_detection_and_resolution() {
        // AMR-NB & AMR-WB magic bytes
        let amr_nb = b"#!AMR\n\x3c\x00\x01\x02";
        let amr_wb = b"#!AMR-WB\n\x44\x00\x01\x02";
        assert_eq!(detect_media_type_from_bytes(amr_nb), Some(MEDIA_AMR));
        assert_eq!(detect_media_type_from_bytes(amr_wb), Some(MEDIA_AMR));
        // Truncated AMR prefix without trailing newline must not match
        assert_eq!(detect_media_type_from_bytes(b"#!AMR"), None);
        assert_eq!(detect_media_type_from_bytes(b"#!AMR-WB"), None);

        // Generic Ogg (`OggS`) vs Ogg Opus (`OggS` + 27-byte header + 1 lacing byte + `OpusHead`)
        let ogg_short = b"OggS\x00\x02\x00\x00";
        let mut ogg_vorbis = vec![0u8; 28];
        ogg_vorbis[..4].copy_from_slice(b"OggS");
        ogg_vorbis[26] = 1; // 1 page segment
        ogg_vorbis[27] = 30; // lacing value
        ogg_vorbis.extend_from_slice(b"\x01vorbis\x00\x00");

        let mut ogg_opus = vec![0u8; 28];
        ogg_opus[..4].copy_from_slice(b"OggS");
        ogg_opus[26] = 1; // 1 page segment
        ogg_opus[27] = 19; // OpusHead length
        ogg_opus.extend_from_slice(b"OpusHead\x01\x01\x38\x01\x80\xbb\x00\x00");

        // Truncated Ogg claiming 255 segments must remain panic-free and return MEDIA_OGG
        let mut ogg_trunc_segs = vec![0u8; 27];
        ogg_trunc_segs[..4].copy_from_slice(b"OggS");
        ogg_trunc_segs[26] = 255;

        assert_eq!(detect_media_type_from_bytes(ogg_short), Some(MEDIA_OGG));
        assert_eq!(detect_media_type_from_bytes(&ogg_vorbis), Some(MEDIA_OGG));
        assert_eq!(detect_media_type_from_bytes(&ogg_opus), Some(MEDIA_OPUS));
        assert_eq!(detect_media_type_from_bytes(&ogg_trunc_segs), Some(MEDIA_OGG));

        // Extension, MIME, and UTI resolution
        assert_eq!(media_type_for_extension("voice.amr"), Some(MEDIA_AMR));
        assert_eq!(media_type_for_extension("dir/CLIP.AWB"), Some(MEDIA_AMR));
        assert_eq!(media_type_for_extension("note.ogg"), Some(MEDIA_OGG));
        assert_eq!(media_type_for_extension("note.oga"), Some(MEDIA_OGG));
        assert_eq!(media_type_for_extension("voice.OPUS"), Some(MEDIA_OPUS));

        assert_eq!(media_type_for_mime("audio/amr"), Some(MEDIA_AMR));
        assert_eq!(media_type_for_mime("audio/amr-wb"), Some(MEDIA_AMR));
        assert_eq!(media_type_for_mime("audio/ogg; codecs=vorbis"), Some(MEDIA_OGG));
        assert_eq!(media_type_for_mime("application/ogg"), Some(MEDIA_OGG));
        assert_eq!(media_type_for_mime("audio/opus"), Some(MEDIA_OPUS));

        assert_eq!(
            media_type_for_uti("org.3gpp.adaptive-multi-rate-audio"),
            Some(MEDIA_AMR)
        );
        assert_eq!(
            media_type_for_uti("org.3gpp.adaptive-multi-rate-wideband-audio"),
            Some(MEDIA_AMR)
        );
        assert_eq!(media_type_for_uti("org.xiph.ogg"), Some(MEDIA_OGG));
        assert_eq!(media_type_for_uti("org.xiph.opus"), Some(MEDIA_OPUS));

        // resolve_media_type honors .opus / audio/opus / org.xiph.opus hints on OggS containers
        assert_eq!(
            resolve_media_type(Some(ogg_short), Some("voice.opus"), None, None),
            Some(MEDIA_OPUS)
        );
        assert_eq!(
            resolve_media_type(Some(ogg_short), None, Some("audio/opus"), None),
            Some(MEDIA_OPUS)
        );
        assert_eq!(
            resolve_media_type(Some(ogg_short), None, None, Some("org.xiph.opus")),
            Some(MEDIA_OPUS)
        );
        assert_eq!(
            resolve_media_type(Some(ogg_short), Some("voice.ogg"), Some("audio/ogg"), None),
            Some(MEDIA_OGG)
        );
        assert_eq!(
            resolve_media_type(Some(amr_wb), Some("fallback.bin"), None, None),
            Some(MEDIA_AMR)
        );
        assert_eq!(
            resolve_media_type(None, None, Some("audio/amr"), None),
            Some(MEDIA_AMR)
        );
    }
}
