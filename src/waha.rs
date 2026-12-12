use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use malabar_core::{
    ActionReceipt, AttachmentKind, CoreError, PlatformAction, PlatformAdapter, PlatformCapability,
    Result,
};
use reqwest::{Client, RequestBuilder};
use serde_json::{Map, Value, json};
use tracing::warn;

const DEFAULT_ADMIN_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct WahaConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub session: String,
    pub instance_id: String,
    pub admin_cache_ttl: Duration,
}

impl WahaConfig {
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<String>,
        session: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: api_key.filter(|k| !k.trim().is_empty()),
            session: session.into(),
            instance_id: instance_id.into(),
            admin_cache_ttl: DEFAULT_ADMIN_CACHE_TTL,
        }
    }
}

pub struct WahaAdapter {
    config: WahaConfig,
    client: Client,
    admin_cache: RwLock<HashMap<String, (Instant, HashSet<String>)>>,
}

impl WahaAdapter {
    pub fn new(config: WahaConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| CoreError::Platform(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            config,
            client,
            admin_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn session(&self) -> &str {
        &self.config.session
    }

    pub fn invalidate_group_cache(&self, group_id: &str) {
        if let Ok(mut cache) = self.admin_cache.write() {
            cache.remove(group_id);
        }
    }

    /// Upsert this adapter's WAHA session webhook config (updates via PUT, or creates via POST on 404).
    pub async fn ensure_session_webhook(
        &self,
        webhook_url: &str,
        hmac_key: Option<&str>,
    ) -> Result<()> {
        let mut webhook = Map::new();
        webhook.insert("url".into(), json!(webhook_url));
        webhook.insert(
            "events".into(),
            json!([
                "message",
                "message.reaction",
                "group.v2.join",
                "group.v2.leave",
                "group.v2.participants",
            ]),
        );
        if let Some(key) = hmac_key.filter(|k| !k.trim().is_empty()) {
            webhook.insert("hmac".into(), json!({ "key": key }));
        }
        let config = json!({ "webhooks": [Value::Object(webhook)] });

        let put_path = format!(
            "/api/sessions/{}",
            encode_path_segment(&self.config.session)
        );
        let put_url = format!("{}{}", self.config.base_url, put_path);
        let resp = self
            .with_auth(self.client.put(&put_url).json(&json!({ "config": config })))
            .send()
            .await
            .map_err(|e| CoreError::Platform(format!("WAHA PUT {put_path} failed: {e}")))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let create_body = json!({
                "name": self.config.session,
                "start": true,
                "config": config,
            });
            let _ = self.post_json("/api/sessions", &create_body).await?;
            return Ok(());
        }

        let _ = parse_response(&put_path, resp).await?;
        Ok(())
    }

    /// Resolve whether `user_id` is an admin in `group_id`. Fails closed (`false`) on error.
    pub async fn is_group_admin(&self, group_id: &str, user_id: &str) -> bool {
        if let Ok(cache) = self.admin_cache.read()
            && let Some((fetched_at, admins)) = cache.get(group_id)
            && fetched_at.elapsed() < self.config.admin_cache_ttl
        {
            return admins.contains(user_id);
        }

        let url = format!(
            "{}/api/{}/groups/{}",
            self.config.base_url,
            encode_path_segment(&self.config.session),
            encode_path_segment(group_id),
        );

        let resp = match self.with_auth(self.client.get(&url)).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!(
                    status = %r.status(),
                    group_id,
                    "WAHA group metadata lookup returned non-success; failing closed on admin check"
                );
                return false;
            }
            Err(e) => {
                warn!(
                    error = %e,
                    group_id,
                    "WAHA group metadata lookup failed; failing closed on admin check"
                );
                return false;
            }
        };

        let body: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, group_id, "failed to parse WAHA group metadata JSON");
                return false;
            }
        };

        let admins = extract_group_admins(&body);
        let is_admin = admins.contains(user_id);
        if let Ok(mut cache) = self.admin_cache.write() {
            cache.insert(group_id.to_string(), (Instant::now(), admins));
        }
        is_admin
    }

    fn with_auth(&self, req: RequestBuilder) -> RequestBuilder {
        match &self.config.api_key {
            Some(key) => req.header("X-Api-Key", key),
            None => req,
        }
    }

    async fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{}", self.config.base_url, path);
        let resp = self
            .with_auth(self.client.post(&url).json(body))
            .send()
            .await
            .map_err(|e| CoreError::Platform(format!("WAHA POST {path} failed: {e}")))?;
        parse_response(path, resp).await
    }

    async fn put_json(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{}", self.config.base_url, path);
        let resp = self
            .with_auth(self.client.put(&url).json(body))
            .send()
            .await
            .map_err(|e| CoreError::Platform(format!("WAHA PUT {path} failed: {e}")))?;
        parse_response(path, resp).await
    }

    async fn delete_path(&self, path: &str) -> Result<()> {
        let url = format!("{}{}", self.config.base_url, path);
        let resp = self
            .with_auth(self.client.delete(&url))
            .send()
            .await
            .map_err(|e| CoreError::Platform(format!("WAHA DELETE {path} failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CoreError::Platform(format!(
                "WAHA DELETE {path} returned {status}: {text}"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl PlatformAdapter for WahaAdapter {
    fn instance_id(&self) -> &str {
        &self.config.instance_id
    }

    fn platform(&self) -> &str {
        "whatsapp"
    }

    fn capabilities(&self) -> HashSet<PlatformCapability> {
        HashSet::from([
            PlatformCapability::SendText,
            PlatformCapability::Reply,
            PlatformCapability::Mentions,
            PlatformCapability::Reactions,
            PlatformCapability::Polls,
            PlatformCapability::MediaReceive,
            PlatformCapability::MediaSend,
            PlatformCapability::DeleteMessage,
            PlatformCapability::DmInitiate,
        ])
    }

    async fn execute(&self, action: PlatformAction) -> Result<ActionReceipt> {
        match action {
            PlatformAction::SendMessage {
                room,
                text,
                reply_to_message_id,
                mentions,
                media,
            } => {
                let (endpoint, body) = match media {
                    None => {
                        let mut obj = Map::new();
                        obj.insert("session".into(), json!(self.config.session));
                        obj.insert("chatId".into(), json!(room.remote_room_id));
                        obj.insert("text".into(), json!(text));
                        if let Some(reply_to) = reply_to_message_id {
                            obj.insert("reply_to".into(), json!(reply_to));
                        }
                        if !mentions.is_empty() {
                            obj.insert("mentions".into(), json!(mentions));
                        }
                        ("/api/sendText", Value::Object(obj))
                    }
                    Some(m) => {
                        let endpoint = match m.kind {
                            AttachmentKind::Image | AttachmentKind::Sticker => "/api/sendImage",
                            AttachmentKind::Video => "/api/sendVideo",
                            AttachmentKind::Audio => "/api/sendVoice",
                            AttachmentKind::Document => "/api/sendFile",
                        };
                        let mut file = Map::new();
                        file.insert("url".into(), json!(m.url));
                        if let Some(filename) = m.filename {
                            file.insert("filename".into(), json!(filename));
                        }
                        let mut obj = Map::new();
                        obj.insert("session".into(), json!(self.config.session));
                        obj.insert("chatId".into(), json!(room.remote_room_id));
                        obj.insert("file".into(), Value::Object(file));
                        if !text.is_empty() && !matches!(m.kind, AttachmentKind::Audio) {
                            obj.insert("caption".into(), json!(text));
                        }
                        if let Some(reply_to) = reply_to_message_id {
                            obj.insert("reply_to".into(), json!(reply_to));
                        }
                        (endpoint, Value::Object(obj))
                    }
                };
                let resp = self.post_json(endpoint, &body).await?;
                Ok(ActionReceipt {
                    message_id: extract_message_id(&resp),
                })
            }

            PlatformAction::SendDm { user_id, text, .. } => {
                let body = json!({
                    "session": self.config.session,
                    "chatId": user_id,
                    "text": text,
                });
                let resp = self.post_json("/api/sendText", &body).await?;
                Ok(ActionReceipt {
                    message_id: extract_message_id(&resp),
                })
            }

            PlatformAction::React {
                room,
                message_id,
                emoji,
            } => {
                let body = json!({
                    "session": self.config.session,
                    "chatId": room.remote_room_id,
                    "messageId": message_id,
                    "reaction": emoji,
                });
                let _ = self.put_json("/api/reaction", &body).await?;
                Ok(ActionReceipt::default())
            }

            PlatformAction::DeleteMessage { room, message_id } => {
                let path = format!(
                    "/api/{}/chats/{}/messages/{}",
                    encode_path_segment(&self.config.session),
                    encode_path_segment(&room.remote_room_id),
                    encode_path_segment(&message_id),
                );
                self.delete_path(&path).await?;
                Ok(ActionReceipt::default())
            }

            PlatformAction::SendPoll {
                room,
                question,
                options,
                allow_multiple,
            } => {
                let body = json!({
                    "session": self.config.session,
                    "chatId": room.remote_room_id,
                    "poll": {
                        "name": question,
                        "options": options,
                        "multipleAnswers": allow_multiple,
                    }
                });
                let resp = self.post_json("/api/sendPoll", &body).await?;
                Ok(ActionReceipt {
                    message_id: extract_message_id(&resp),
                })
            }
        }
    }
}

async fn parse_response(path: &str, resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| CoreError::Platform(format!("failed reading WAHA {path} body: {e}")))?;
    if !status.is_success() {
        return Err(CoreError::Platform(format!(
            "WAHA {path} returned {status}: {text}"
        )));
    }
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text)
        .map_err(|e| CoreError::Platform(format!("invalid JSON from WAHA {path}: {e}")))
}

/// Extract message ID from WAHA responses across engines (`id: "..."` or `id._serialized`).
pub(crate) fn extract_message_id(val: &Value) -> Option<String> {
    match val.get("id") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Object(obj)) => obj
            .get("_serialized")
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        _ => None,
    }
}

/// Extract admin JIDs/LIDs from WAHA group metadata across GOWS, NOWEB, and WEBJS shapes.
pub(crate) fn extract_group_admins(group: &Value) -> HashSet<String> {
    let mut admins = HashSet::new();
    let list = group
        .get("participants")
        .or_else(|| group.get("Participants"))
        .and_then(Value::as_array);
    let Some(participants) = list else {
        return admins;
    };

    for p in participants {
        let is_admin = p
            .get("role")
            .and_then(Value::as_str)
            .is_some_and(|r| matches!(r, "admin" | "superadmin"))
            || p.get("isAdmin").and_then(Value::as_bool).unwrap_or(false)
            || p.get("isSuperAdmin")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || p.get("IsAdmin").and_then(Value::as_bool).unwrap_or(false)
            || p.get("IsSuperAdmin")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if !is_admin {
            continue;
        }
        for key in ["id", "jid", "JID", "lid", "LID"] {
            if let Some(id) = p.get(key).and_then(Value::as_str)
                && !id.is_empty()
            {
                admins.insert(id.to_string());
            }
        }
    }
    admins
}

/// Percent-encode a single URI path segment (RFC 3986 unreserved characters pass through).
pub fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
