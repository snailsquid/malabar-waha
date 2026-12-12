use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use malabar_core::{
    AttachmentKind, AttachmentMeta, IncomingMessage, MalabarEngine, PlatformAdapter, RoomEvent,
    RoomEventKind, RoomKey, RoomKind, Sender,
};
use serde_json::Value;
use sha2::Sha512;
use tracing::{debug, error, warn};

use crate::anti_ban::{InboundCooldown, ThrottleDecision};
use crate::waha::{WahaAdapter, extract_message_id};

type HmacSha512 = Hmac<Sha512>;

#[derive(Clone)]
pub struct WebhookState {
    pub engine: Arc<MalabarEngine>,
    pub adapter: Arc<WahaAdapter>,
    pub webhook_secret: Option<String>,
    pub inbound_cooldown: Arc<InboundCooldown>,
}

impl WebhookState {
    pub fn new(
        engine: Arc<MalabarEngine>,
        adapter: Arc<WahaAdapter>,
        webhook_secret: Option<String>,
    ) -> Self {
        Self {
            engine,
            adapter,
            webhook_secret,
            inbound_cooldown: Arc::new(InboundCooldown::default()),
        }
    }

    pub fn with_inbound_cooldown(mut self, inbound_cooldown: Arc<InboundCooldown>) -> Self {
        self.inbound_cooldown = inbound_cooldown;
        self
    }
}

pub fn webhook_router(state: WebhookState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/webhook", post(handle_webhook))
        .with_state(state)
}

/// Verify WAHA's `X-Webhook-Hmac` (hex HMAC-SHA512 over raw request body) in constant time.
pub fn verify_webhook_hmac(
    secret: &str,
    signature_header: &str,
    algorithm_header: Option<&str>,
    raw_body: &[u8],
) -> bool {
    if let Some(alg) = algorithm_header
        && !alg.trim().eq_ignore_ascii_case("sha512")
    {
        return false;
    }

    let trimmed = signature_header.trim();
    let hex_str = trimmed
        .strip_prefix("sha512=")
        .or_else(|| trimmed.strip_prefix("SHA512="))
        .unwrap_or(trimmed);

    let Some(sig_bytes) = decode_hex(hex_str) else {
        return false;
    };

    let Ok(mut mac) = HmacSha512::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(raw_body);
    mac.verify_slice(&sig_bytes).is_ok()
}

async fn handle_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if let Some(secret) = state.webhook_secret.as_deref() {
        let sig = headers
            .get("x-webhook-hmac")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let alg = headers
            .get("x-webhook-hmac-algorithm")
            .and_then(|v| v.to_str().ok());
        if sig.is_empty() || !verify_webhook_hmac(secret, sig, alg, &body) {
            warn!("rejected WAHA webhook with invalid or missing HMAC signature");
            return StatusCode::UNAUTHORIZED;
        }
    }

    let envelope: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "invalid JSON in WAHA webhook body");
            return StatusCode::BAD_REQUEST;
        }
    };

    if let Some(session) = envelope.get("session").and_then(Value::as_str)
        && session != state.adapter.session()
    {
        debug!(
            session,
            expected = state.adapter.session(),
            "ignoring webhook for different WAHA session"
        );
        return StatusCode::OK;
    }

    let event_name = envelope.get("event").and_then(Value::as_str).unwrap_or("");
    let Some(payload) = envelope.get("payload") else {
        return StatusCode::OK;
    };

    let events =
        normalize_events(event_name, payload, &state.adapter, &state.inbound_cooldown).await;
    for event in events {
        if let Err(e) = state.engine.handle_event(event).await {
            error!(error = %e, event_name, "malabar-core failed handling WAHA event");
        }
    }

    StatusCode::OK
}

async fn normalize_events(
    event_name: &str,
    payload: &Value,
    adapter: &WahaAdapter,
    inbound_cooldown: &InboundCooldown,
) -> Vec<RoomEvent> {
    match event_name {
        "message" => normalize_message(payload, adapter, inbound_cooldown)
            .await
            .into_iter()
            .collect(),
        "message.reaction" => normalize_reaction(payload, adapter, inbound_cooldown)
            .await
            .into_iter()
            .collect(),
        "group.v2.participants" => normalize_group_participants(payload, adapter),
        "group.v2.join" | "group.v2.leave" => {
            if let Some(group_id) = extract_group_id(payload) {
                adapter.invalidate_group_cache(group_id);
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

async fn normalize_message(
    payload: &Value,
    adapter: &WahaAdapter,
    inbound_cooldown: &InboundCooldown,
) -> Option<RoomEvent> {
    if payload
        .get("fromMe")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }

    let chat_id = payload.get("from").and_then(Value::as_str)?;
    let message_id = extract_message_id(payload)?;
    let room_kind = classify_room_kind(chat_id);
    let sender_id = resolve_sender_id(payload, chat_id, room_kind);
    if !allow_inbound(inbound_cooldown, "message", chat_id, &sender_id) {
        return None;
    }

    let is_platform_admin = match room_kind {
        RoomKind::Dm => true,
        RoomKind::Group => adapter.is_group_admin(chat_id, &sender_id).await,
    };

    let text = payload
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let reply_to_message_id = extract_reply_to(payload);
    let mentions = extract_mentions(payload);
    let attachments = extract_attachments(payload);
    let timestamp = extract_timestamp(payload);

    Some(RoomEvent {
        room: RoomKey::new(adapter.instance_id(), adapter.platform(), chat_id),
        room_kind,
        kind: RoomEventKind::Message(IncomingMessage {
            message_id,
            sender: Sender {
                user_id: sender_id,
                display_name: extract_display_name(payload),
                is_platform_admin,
            },
            text,
            reply_to_message_id,
            mentions,
            attachments,
            timestamp,
        }),
    })
}

async fn normalize_reaction(
    payload: &Value,
    adapter: &WahaAdapter,
    inbound_cooldown: &InboundCooldown,
) -> Option<RoomEvent> {
    if payload
        .get("fromMe")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }

    let chat_id = payload.get("from").and_then(Value::as_str)?;
    let reaction = payload.get("reaction")?;
    let emoji = reaction
        .get("text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let target_msg_id = reaction
        .get("messageId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();

    let room_kind = classify_room_kind(chat_id);
    let sender_id = resolve_sender_id(payload, chat_id, room_kind);
    if !allow_inbound(inbound_cooldown, "message.reaction", chat_id, &sender_id) {
        return None;
    }

    let is_platform_admin = match room_kind {
        RoomKind::Dm => true,
        RoomKind::Group => adapter.is_group_admin(chat_id, &sender_id).await,
    };

    Some(RoomEvent {
        room: RoomKey::new(adapter.instance_id(), adapter.platform(), chat_id),
        room_kind,
        kind: RoomEventKind::Reaction {
            message_id: target_msg_id,
            sender: Sender {
                user_id: sender_id,
                display_name: extract_display_name(payload),
                is_platform_admin,
            },
            emoji,
            timestamp: extract_timestamp(payload),
        },
    })
}

fn allow_inbound(
    cooldown: &InboundCooldown,
    event_name: &str,
    chat_id: &str,
    sender_id: &str,
) -> bool {
    match cooldown.check(chat_id, sender_id) {
        ThrottleDecision::Allowed => true,
        ThrottleDecision::DroppedUser => {
            warn!(
                event = event_name,
                chat_id,
                sender_id,
                scope = "user",
                "throttled inbound WAHA event; silently dropping"
            );
            false
        }
        ThrottleDecision::DroppedRoom => {
            warn!(
                event = event_name,
                chat_id,
                sender_id,
                scope = "room",
                "throttled inbound WAHA event; silently dropping"
            );
            false
        }
    }
}

fn normalize_group_participants(payload: &Value, adapter: &WahaAdapter) -> Vec<RoomEvent> {
    let Some(group_id) = extract_group_id(payload) else {
        return Vec::new();
    };
    adapter.invalidate_group_cache(group_id);

    let action = payload.get("type").and_then(Value::as_str).unwrap_or("");
    let is_join = match action {
        "join" => true,
        "leave" => false,
        _ => return Vec::new(),
    };

    let Some(participants) = payload.get("participants").and_then(Value::as_array) else {
        return Vec::new();
    };
    let timestamp = extract_timestamp(payload);

    participants
        .iter()
        .filter_map(|p| {
            let user_id = p
                .get("id")
                .or_else(|| p.get("jid"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_string();
            let kind = if is_join {
                RoomEventKind::MemberJoin {
                    user_id,
                    display_name: None,
                    timestamp,
                }
            } else {
                RoomEventKind::MemberLeave {
                    user_id,
                    display_name: None,
                    timestamp,
                }
            };
            Some(RoomEvent {
                room: RoomKey::new(adapter.instance_id(), adapter.platform(), group_id),
                room_kind: RoomKind::Group,
                kind,
            })
        })
        .collect()
}

fn classify_room_kind(chat_id: &str) -> RoomKind {
    if chat_id.ends_with("@g.us") {
        RoomKind::Group
    } else {
        RoomKind::Dm
    }
}

fn resolve_sender_id(payload: &Value, chat_id: &str, room_kind: RoomKind) -> String {
    if matches!(room_kind, RoomKind::Group) {
        if let Some(p) = payload
            .get("participant")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return p.to_string();
        }
        if let Some(p) = payload
            .pointer("/_data/Info/Sender")
            .or_else(|| payload.pointer("/_data/key/participant"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return p.to_string();
        }
    }
    chat_id.to_string()
}

fn extract_group_id(payload: &Value) -> Option<&str> {
    payload
        .pointer("/group/id")
        .or_else(|| payload.get("chatId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn extract_display_name(payload: &Value) -> Option<String> {
    payload
        .pointer("/_data/notifyName")
        .or_else(|| payload.pointer("/_data/Info/PushName"))
        .or_else(|| payload.pointer("/_data/pushName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_reply_to(payload: &Value) -> Option<String> {
    payload
        .pointer("/replyTo/id")
        .or_else(|| payload.pointer("/_data/quotedStanzaID"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_mentions(payload: &Value) -> Vec<String> {
    payload
        .get("mentions")
        .or_else(|| payload.pointer("/_data/mentionedIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_attachments(payload: &Value) -> Vec<AttachmentMeta> {
    let Some(media) = payload.get("media").filter(|v| v.is_object()) else {
        return Vec::new();
    };
    let mime_type = media
        .get("mimetype")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let kind = match mime_type.as_deref() {
        Some("image/webp") => AttachmentKind::Sticker,
        Some(m) if m.starts_with("image/") => AttachmentKind::Image,
        Some(m) if m.starts_with("audio/") => AttachmentKind::Audio,
        Some(m) if m.starts_with("video/") => AttachmentKind::Video,
        _ => AttachmentKind::Document,
    };
    vec![AttachmentMeta {
        kind,
        mime_type,
        filename: media
            .get("filename")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        size_bytes: media.get("size").and_then(Value::as_u64),
        url: media
            .get("url")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        platform_media_id: None,
    }]
}

fn extract_timestamp(payload: &Value) -> DateTime<Utc> {
    payload
        .get("timestamp")
        .and_then(Value::as_i64)
        .and_then(|secs| Utc.timestamp_opt(secs, 0).single())
        .unwrap_or_else(Utc::now)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
