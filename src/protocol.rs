use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Maximum allowed lifetime of an offer in milliseconds.
pub const MAX_OFFER_LIFETIME_MS: u64 = 30_000;

/// Fast stack-allocated 8-byte key identifier (`u64` big-endian) for O(1) sharded routing.
pub type KeyId = u64;

/// Fast stack-allocated 32-byte session / offer identifier.
pub type OfferId = [u8; 32];

/// Fast stack-allocated SHA-256 digest.
pub type Digest32 = [u8; 32];

/// Incoming JSON offer published by a Mach edge on `POST /v1/offers`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OfferPayload {
    pub token: String,
    pub key_id: String,
    #[serde(rename = "tunnelIp")]
    pub tunnel_ip: String,
    pub expires_at: u64,
}

/// Minimal SSE wake-up event sent to minitun on `GET /v1/offers`.
#[derive(Debug, Serialize)]
struct SseOfferData<'a> {
    #[serde(rename = "tunnelIp")]
    tunnel_ip: &'a str,
    token: &'a str,
}

/// Validated offer with zero-copy stack keys for O(1) routing and dedup.
#[derive(Debug, Clone)]
pub struct ValidatedOffer {
    pub id: OfferId,
    pub key_id: KeyId,
    pub expires_at: u64,
    pub fingerprint: Digest32,
    pub sse_frame: bytes::Bytes,
}

/// Computes SHA-256 of arbitrary bytes.
#[inline]
pub fn sha256(data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Constant-time equality for 32-byte digests.
#[inline]
pub fn ct_eq_32(a: &Digest32, b: &Digest32) -> bool {
    a.ct_eq(b).into()
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Parses a strictly lowercase 16-hex-character `key_id` into a `u64` without allocating.
#[inline]
pub fn parse_key_id(raw: &str) -> Option<KeyId> {
    let bytes = raw.as_bytes();
    if bytes.len() != 16 {
        return None;
    }
    let mut out = 0u64;
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out = (out << 8) | u64::from((hi << 4) | lo);
    }
    Some(out)
}

/// Formats a `KeyId` (`u64`) back into lowercase 16-char hex.
pub fn format_key_id(key_id: KeyId) -> String {
    format!("{key_id:016x}")
}

/// Parses a strictly lowercase 64-hex-character digest/offer ID into `[u8; 32]` without allocating.
#[inline]
pub fn parse_hex_32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Validates a literal IPv4/IPv6 `SocketAddr` with non-zero port.
#[inline]
fn is_valid_socket_addr(raw: &str) -> bool {
    raw.parse::<SocketAddr>().is_ok_and(|addr| addr.port() != 0)
}

/// Validates and pre-serializes an incoming offer into a single `Bytes` SSE frame.
pub fn validate_offer(payload: OfferPayload, now_ms: u64) -> Option<ValidatedOffer> {
    let id = parse_hex_32(&payload.token)?;
    let key_id = parse_key_id(&payload.key_id)?;
    if !is_valid_socket_addr(&payload.tunnel_ip) {
        return None;
    }
    if payload.expires_at <= now_ms
        || payload.expires_at > now_ms.saturating_add(MAX_OFFER_LIFETIME_MS)
    {
        return None;
    }

    let sse_json = serde_json::to_string(&SseOfferData {
        tunnel_ip: &payload.tunnel_ip,
        token: &payload.token,
    })
    .ok()?;
    let fingerprint = sha256(sse_json.as_bytes());
    let mut frame = Vec::with_capacity(4 + payload.token.len() + 21 + sse_json.len() + 2);
    frame.extend_from_slice(b"id: ");
    frame.extend_from_slice(payload.token.as_bytes());
    frame.extend_from_slice(b"\nevent: offer\ndata: ");
    frame.extend_from_slice(sse_json.as_bytes());
    frame.extend_from_slice(b"\n\n");

    Some(ValidatedOffer {
        id,
        key_id,
        expires_at: payload.expires_at,
        fingerprint,
        sse_frame: bytes::Bytes::from(frame),
    })
}

/// Parses an agent `Bearer <16-hex key_id>:<64-hex secret>` credential without allocating.
#[inline]
pub fn parse_agent_bearer(token: &str) -> Option<(KeyId, Digest32)> {
    let bytes = token.as_bytes();
    if bytes.len() != 16 + 1 + 64 || bytes[16] != b':' {
        return None;
    }
    let key_id = parse_key_id(&token[..16])?;
    let secret = &token[17..];
    // Validate secret is strictly lowercase 64-hex (matches Luru key format).
    parse_hex_32(secret)?;
    Some((key_id, sha256(secret.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_hex_roundtrip_and_rejection() {
        let key = parse_key_id("0102030405060708").unwrap();
        assert_eq!(format_key_id(key), "0102030405060708");
        assert!(parse_key_id("010203040506070G").is_none());
        assert!(parse_key_id("010203040506070A").is_none()); // uppercase rejected
        assert!(parse_key_id("0102").is_none());
    }

    #[test]
    fn validate_offer_enforces_ttl_and_socket_addrs() {
        let now = 1_700_000_000_000u64;
        let valid = OfferPayload {
            token: "ab".repeat(32),
            key_id: "0102030405060708".to_string(),
            tunnel_ip: "100.86.39.124:25565".to_string(),
            expires_at: now + 10_000,
        };
        let parsed = validate_offer(valid.clone(), now).expect("valid offer");
        assert_eq!(parsed.key_id, 0x0102030405060708);
        let frame_str = std::str::from_utf8(&parsed.sse_frame).unwrap();
        assert!(frame_str.starts_with("id: "));
        assert!(
            frame_str.contains(
                "\nevent: offer\ndata: {\"tunnelIp\":\"100.86.39.124:25565\",\"token\":\""
            )
        );
        assert!(!frame_str.contains("key_id"));
        assert!(!frame_str.contains("expires_at"));
        assert!(frame_str.ends_with("\n\n"));

        // Expired
        let mut expired = valid.clone();
        expired.expires_at = now;
        assert!(validate_offer(expired, now).is_none());

        // Exceeds 30s lifetime
        let mut too_far = valid.clone();
        too_far.expires_at = now + MAX_OFFER_LIFETIME_MS + 1;
        assert!(validate_offer(too_far, now).is_none());

        // Port 0 rejected
        let mut zero_port = valid;
        zero_port.tunnel_ip = "100.86.39.124:0".to_string();
        assert!(validate_offer(zero_port, now).is_none());
    }

    #[test]
    fn parse_agent_bearer_validates_format() {
        let secret = "11".repeat(32);
        let token = format!("0102030405060708:{secret}");
        let (key_id, digest) = parse_agent_bearer(&token).expect("valid bearer");
        assert_eq!(key_id, 0x0102030405060708);
        assert_eq!(digest, sha256(secret.as_bytes()));
        assert!(parse_agent_bearer("0102030405060708:short").is_none());
        assert!(parse_agent_bearer("bad").is_none());
    }
}
