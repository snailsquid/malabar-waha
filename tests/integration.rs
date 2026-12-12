use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use hmac::{Hmac, Mac};
use malabar_core::{
    AllowAllPolicy, AttachmentKind, EngineConfig, MalabarEngine, MemoryPersistence, OutboundMedia,
    PlatformAction, PlatformAdapter, PreBundledRegistry, RoomKey,
};
use malabar_waha::{
    InboundCooldown, InboundCooldownConfig, OutboundRateLimitConfig, TypingConfig, WahaAdapter,
    WahaConfig, WebhookState, verify_webhook_hmac, webhook_router,
};
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::sync::Mutex;

type HmacSha512 = Hmac<Sha512>;

type RecordedCall = (String, String, Option<String>, Value);
type MockResponse = (StatusCode, Option<String>, Value);

#[derive(Clone)]
struct MockWahaState {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    group_lookups: Arc<Mutex<usize>>,
    session_exists: Arc<Mutex<bool>>,
    send_text_responses: Arc<Mutex<VecDeque<MockResponse>>>,
    start_typing_status: Arc<Mutex<StatusCode>>,
}

impl Default for MockWahaState {
    fn default() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            group_lookups: Arc::new(Mutex::new(0)),
            session_exists: Arc::new(Mutex::new(false)),
            send_text_responses: Arc::new(Mutex::new(VecDeque::new())),
            start_typing_status: Arc::new(Mutex::new(StatusCode::OK)),
        }
    }
}

async fn spawn_mock_waha() -> (String, MockWahaState) {
    let state = MockWahaState::default();
    let app = Router::new()
        .route(
            "/api/sendText",
            post(
                |State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let key = headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    s.calls
                        .lock()
                        .await
                        .push(("POST".into(), "/api/sendText".into(), key, body));
                    if let Some((status, retry_after, resp_body)) =
                        s.send_text_responses.lock().await.pop_front()
                    {
                        let mut resp_headers = HeaderMap::new();
                        if let Some(ra) = retry_after {
                            resp_headers.insert("retry-after", HeaderValue::from_str(&ra).unwrap());
                        }
                        return (status, resp_headers, Json(resp_body)).into_response();
                    }
                    (StatusCode::OK, Json(json!({ "id": "true_chat_sent1" }))).into_response()
                },
            ),
        )
        .route(
            "/api/startTyping",
            post(
                |State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let key = headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    s.calls
                        .lock()
                        .await
                        .push(("POST".into(), "/api/startTyping".into(), key, body));
                    let status = *s.start_typing_status.lock().await;
                    (status, Json(json!({})))
                },
            ),
        )
        .route(
            "/api/sendImage",
            post(|State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                s.calls.lock().await.push(("POST".into(), "/api/sendImage".into(), key, body));
                (StatusCode::OK, Json(json!({ "id": { "_serialized": "true_chat_img1" } })))
            }),
        )
        .route(
            "/api/sendPoll",
            post(|State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                s.calls.lock().await.push(("POST".into(), "/api/sendPoll".into(), key, body));
                (StatusCode::OK, Json(json!({ "id": "true_chat_poll1" })))
            }),
        )
        .route(
            "/api/reaction",
            put(|State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                s.calls.lock().await.push(("PUT".into(), "/api/reaction".into(), key, body));
                (StatusCode::OK, Json(json!({})))
            }),
        )
        .route(
            "/api/{session}/chats/{chat_id}/messages/{msg_id}",
            delete(
                |State(s): State<MockWahaState>,
                 headers: HeaderMap,
                 Path((session, chat_id, msg_id)): Path<(String, String, String)>| async move {
                    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                    s.calls.lock().await.push((
                        "DELETE".into(),
                        format!("/api/{session}/chats/{chat_id}/messages/{msg_id}"),
                        key,
                        Value::Null,
                    ));
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/api/{session}/groups/{group_id}",
            get(
                |State(s): State<MockWahaState>, Path((_session, _group_id)): Path<(String, String)>| async move {
                    *s.group_lookups.lock().await += 1;
                    Json(json!({
                        "participants": [
                            { "id": "628111@c.us", "role": "admin" },
                            { "id": "628222@c.us", "role": "participant" }
                        ]
                    }))
                },
            ),
        )
        .route(
            "/api/sessions",
            post(|State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                *s.session_exists.lock().await = true;
                s.calls.lock().await.push(("POST".into(), "/api/sessions".into(), key, body));
                (StatusCode::CREATED, Json(json!({ "name": "default" })))
            }),
        )
        .route(
            "/api/sessions/{session}",
            put(|State(s): State<MockWahaState>, headers: HeaderMap, Path(session): Path<String>, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                if !*s.session_exists.lock().await {
                    return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
                }
                s.calls.lock().await.push(("PUT".into(), format!("/api/sessions/{session}"), key, body));
                (StatusCode::OK, Json(json!({ "name": session })))
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn sign_sha512(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha512::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn hmac_verification_checks_signature_and_algorithm() {
    let body = br#"{"event":"message"}"#;
    let sig = sign_sha512("top-secret", body);
    assert!(verify_webhook_hmac(
        "top-secret",
        &sig,
        Some("sha512"),
        body
    ));
    assert!(verify_webhook_hmac(
        "top-secret",
        &format!("sha512={sig}"),
        None,
        body
    ));
    assert!(!verify_webhook_hmac(
        "wrong-secret",
        &sig,
        Some("sha512"),
        body
    ));
    assert!(!verify_webhook_hmac(
        "top-secret",
        &sig,
        Some("sha256"),
        body
    ));
    assert!(!verify_webhook_hmac(
        "top-secret",
        "not-hex!",
        Some("sha512"),
        body
    ));
}

#[tokio::test]
async fn outbound_actions_hit_expected_waha_endpoints() {
    let (base_url, mock) = spawn_mock_waha().await;
    let adapter = WahaAdapter::new(
        WahaConfig::new(base_url, Some("secret-api-key".into()), "default", "waha-1")
            .with_rate_limit(OutboundRateLimitConfig::disabled()),
    )
    .unwrap();
    let room = RoomKey::new("waha-1", "whatsapp", "120363@g.us");

    let receipt = adapter
        .execute(PlatformAction::SendMessage {
            room: room.clone(),
            text: "hi".into(),
            reply_to_message_id: Some("false_120363@g.us_M1".into()),
            mentions: vec!["628111@c.us".into()],
            media: None,
        })
        .await
        .unwrap();
    assert_eq!(receipt.message_id.as_deref(), Some("true_chat_sent1"));

    let img_receipt = adapter
        .execute(PlatformAction::SendMessage {
            room: room.clone(),
            text: "pic".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: Some(OutboundMedia {
                kind: AttachmentKind::Image,
                url: "https://example.com/a.jpg".into(),
                filename: Some("a.jpg".into()),
            }),
        })
        .await
        .unwrap();
    assert_eq!(img_receipt.message_id.as_deref(), Some("true_chat_img1"));

    let poll_receipt = adapter
        .execute(PlatformAction::SendPoll {
            room: room.clone(),
            question: "Lunch?".into(),
            options: vec!["Ramen".into(), "Tacos".into()],
            allow_multiple: false,
        })
        .await
        .unwrap();
    assert_eq!(poll_receipt.message_id.as_deref(), Some("true_chat_poll1"));

    adapter
        .execute(PlatformAction::React {
            room: room.clone(),
            message_id: "m1".into(),
            emoji: "🔥".into(),
        })
        .await
        .unwrap();

    adapter
        .execute(PlatformAction::DeleteMessage {
            room,
            message_id: "true_120363@g.us_M1".into(),
        })
        .await
        .unwrap();

    let calls = mock.calls.lock().await;
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[0].1, "/api/sendText");
    assert_eq!(calls[0].2.as_deref(), Some("secret-api-key"));
    assert_eq!(calls[0].3["reply_to"], "false_120363@g.us_M1");
    assert_eq!(calls[1].1, "/api/sendImage");
    assert_eq!(calls[2].1, "/api/sendPoll");
    assert_eq!(calls[3].0, "PUT");
    assert_eq!(calls[3].1, "/api/reaction");
    assert_eq!(calls[4].0, "DELETE");
    assert_eq!(
        calls[4].1,
        "/api/default/chats/120363@g.us/messages/true_120363@g.us_M1"
    );
}

#[tokio::test]
async fn webhook_verifies_hmac_routes_to_engine_and_caches_group_admins() {
    let (waha_url, mock) = spawn_mock_waha().await;
    let adapter = Arc::new(
        WahaAdapter::new(
            WahaConfig::new(waha_url, Some("api-key".into()), "default", "waha-1")
                .with_rate_limit(OutboundRateLimitConfig::disabled()),
        )
        .unwrap(),
    );

    let engine = Arc::new(MalabarEngine::new(
        Arc::new(MemoryPersistence::new()),
        Arc::new(PreBundledRegistry::new()),
        Arc::new(AllowAllPolicy),
        EngineConfig::default(),
    ));
    engine.register_adapter(adapter.clone());

    let webhook_secret = "wh-secret";
    let app = webhook_router(
        WebhookState::new(engine, adapter, Some(webhook_secret.into())).with_inbound_cooldown(
            Arc::new(InboundCooldown::new(InboundCooldownConfig::disabled())),
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let url = format!("http://{wh_addr}/webhook");

    // 1. Unsigned request is rejected with 401.
    let res = client
        .post(&url)
        .body(r#"{"event":"message","session":"default","payload":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Signed group admin `.prefix ?` triggers admin lookup + outbound reply via WAHA.
    let payload = serde_json::to_vec(&json!({
        "event": "message",
        "session": "default",
        "payload": {
            "id": "false_120363@g.us_MSG1",
            "from": "120363@g.us",
            "participant": "628111@c.us",
            "fromMe": false,
            "body": ".prefix ?",
            "timestamp": 1735000000
        }
    }))
    .unwrap();
    let res = client
        .post(&url)
        .header("x-webhook-hmac", sign_sha512(webhook_secret, &payload))
        .header("x-webhook-hmac-algorithm", "sha512")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(*mock.group_lookups.lock().await, 1);

    // 3. Second group message uses cached admin set (no extra group lookup).
    let payload2 = serde_json::to_vec(&json!({
        "event": "message",
        "session": "default",
        "payload": {
            "id": "false_120363@g.us_MSG2",
            "from": "120363@g.us",
            "participant": "628111@c.us",
            "fromMe": false,
            "body": "?help",
            "timestamp": 1735000001
        }
    }))
    .unwrap();
    let res = client
        .post(&url)
        .header("x-webhook-hmac", sign_sha512(webhook_secret, &payload2))
        .body(payload2)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(*mock.group_lookups.lock().await, 1);

    // 4. `fromMe: true` is ignored (no outbound message sent).
    let calls_before = mock.calls.lock().await.len();
    let self_msg = serde_json::to_vec(&json!({
        "event": "message",
        "session": "default",
        "payload": {
            "id": "true_120363@g.us_SELF",
            "from": "120363@g.us",
            "fromMe": true,
            "body": "?help",
            "timestamp": 1735000002
        }
    }))
    .unwrap();
    let res = client
        .post(&url)
        .header("x-webhook-hmac", sign_sha512(webhook_secret, &self_msg))
        .body(self_msg)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(mock.calls.lock().await.len(), calls_before);

    // 5. `group.v2.participants` invalidates group admin cache.
    let part_evt = serde_json::to_vec(&json!({
        "event": "group.v2.participants",
        "session": "default",
        "payload": {
            "group": { "id": "120363@g.us" },
            "type": "promote",
            "participants": [{ "id": "628222@c.us", "role": "admin" }]
        }
    }))
    .unwrap();
    let res = client
        .post(&url)
        .header("x-webhook-hmac", sign_sha512(webhook_secret, &part_evt))
        .body(part_evt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Next message re-fetches group metadata.
    let payload3 = serde_json::to_vec(&json!({
        "event": "message",
        "session": "default",
        "payload": {
            "id": "false_120363@g.us_MSG3",
            "from": "120363@g.us",
            "participant": "628222@c.us",
            "fromMe": false,
            "body": "?help",
            "timestamp": 1735000003
        }
    }))
    .unwrap();
    let _ = client
        .post(&url)
        .header("x-webhook-hmac", sign_sha512(webhook_secret, &payload3))
        .body(payload3)
        .send()
        .await
        .unwrap();
    assert_eq!(*mock.group_lookups.lock().await, 2);

    // Verify replies actually went out with the new prefix confirmation.
    let calls = mock.calls.lock().await;
    assert!(calls.len() >= 2);
    assert!(calls[0].3["text"].as_str().unwrap_or("").contains("?"));
}

#[tokio::test]
async fn ensure_session_webhook_creates_on_404_and_updates_when_existing() {
    let (base_url, mock) = spawn_mock_waha().await;
    let adapter = WahaAdapter::new(WahaConfig::new(
        base_url,
        Some("api-key".into()),
        "default",
        "waha-1",
    ))
    .unwrap();

    // Session does not exist yet -> PUT returns 404, falls back to POST /api/sessions with hmac.key.
    adapter
        .ensure_session_webhook("http://100.70.135.78:8080/webhook", Some("hmac-secret"))
        .await
        .unwrap();

    // Session now exists -> PUT /api/sessions/default succeeds directly.
    adapter
        .ensure_session_webhook("http://100.70.135.78:8080/webhook", Some("hmac-secret"))
        .await
        .unwrap();

    let calls = mock.calls.lock().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "POST");
    assert_eq!(calls[0].1, "/api/sessions");
    assert_eq!(calls[0].3["name"], "default");
    assert_eq!(
        calls[0].3["config"]["webhooks"][0]["hmac"]["key"],
        "hmac-secret"
    );
    assert_eq!(calls[1].0, "PUT");
    assert_eq!(calls[1].1, "/api/sessions/default");
    assert_eq!(
        calls[1].3["config"]["webhooks"][0]["url"],
        "http://100.70.135.78:8080/webhook"
    );
}

fn fast_outbound_config() -> OutboundRateLimitConfig {
    OutboundRateLimitConfig {
        enabled: true,
        global_max_per_min: 600,
        global_burst: 10,
        global_min_interval: Duration::ZERO,
        per_chat_interval: Duration::ZERO,
        jitter_min: Duration::ZERO,
        jitter_max: Duration::ZERO,
        dm_max_per_hour: 60,
        dm_burst: 2,
        reaction_max_per_min: 60,
        reaction_burst: 3,
        poll_max_per_min: 60,
        poll_burst: 2,
        max_concurrent: 2,
        max_queue_depth: 8,
        max_queue_wait: Duration::from_millis(200),
        backoff_initial: Duration::from_millis(500),
        backoff_max: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn outbound_per_chat_isolation_and_queue_wait_fast_fail() {
    let (base_url, mock) = spawn_mock_waha().await;
    let mut cfg = fast_outbound_config();
    cfg.per_chat_interval = Duration::from_secs(5);
    cfg.max_queue_wait = Duration::from_millis(150);

    let adapter =
        WahaAdapter::new(WahaConfig::new(base_url, None, "default", "waha-1").with_rate_limit(cfg))
            .unwrap();
    let room_a = RoomKey::new("waha-1", "whatsapp", "111@g.us");
    let room_b = RoomKey::new("waha-1", "whatsapp", "222@g.us");

    // 1st message to room A succeeds.
    adapter
        .execute(PlatformAction::SendMessage {
            room: room_a.clone(),
            text: "first-a".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();

    // 2nd immediate message to room A fast-fails because 5s > 150ms max_queue_wait.
    let err = adapter
        .execute(PlatformAction::SendMessage {
            room: room_a,
            text: "second-a".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("rate-limited"), "err was: {err}");

    // Room B is isolated from room A's per-chat pacing and succeeds immediately.
    adapter
        .execute(PlatformAction::SendMessage {
            room: room_b,
            text: "first-b".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();

    let calls = mock.calls.lock().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].3["chatId"], "111@g.us");
    assert_eq!(calls[1].3["chatId"], "222@g.us");
}

#[tokio::test]
async fn outbound_429_and_rate_limit_500_trigger_backoff_and_recover() {
    let (base_url, mock) = spawn_mock_waha().await;
    let mut cfg = fast_outbound_config();
    cfg.backoff_initial = Duration::from_millis(40);
    cfg.backoff_max = Duration::from_secs(5);
    cfg.max_queue_wait = Duration::from_millis(200);

    let adapter =
        WahaAdapter::new(WahaConfig::new(base_url, None, "default", "waha-1").with_rate_limit(cfg))
            .unwrap();
    let room = RoomKey::new("waha-1", "whatsapp", "120363@g.us");

    // Queue a 429 with Retry-After: 2s (> max_queue_wait 200ms).
    mock.send_text_responses.lock().await.push_back((
        StatusCode::TOO_MANY_REQUESTS,
        Some("2".into()),
        json!({ "error": "slow down" }),
    ));

    let err1 = adapter
        .execute(PlatformAction::SendMessage {
            room: room.clone(),
            text: "triggers-429".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap_err();
    assert!(err1.to_string().contains("429"), "err1 was: {err1}");

    // Immediately following send fast-fails without hitting WAHA.
    let err2 = adapter
        .execute(PlatformAction::SendMessage {
            room: room.clone(),
            text: "blocked-by-backoff".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("backoff"), "err2 was: {err2}");
    assert_eq!(mock.calls.lock().await.len(), 1);

    // Separate adapter with short backoff recovers automatically after a 500 rate-overlimit.
    let (base_url2, mock2) = spawn_mock_waha().await;
    let mut short_cfg = fast_outbound_config();
    short_cfg.backoff_initial = Duration::from_millis(30);
    short_cfg.max_queue_wait = Duration::from_millis(500);
    let adapter2 = WahaAdapter::new(
        WahaConfig::new(base_url2, None, "default", "waha-2").with_rate_limit(short_cfg),
    )
    .unwrap();
    mock2.send_text_responses.lock().await.push_back((
        StatusCode::INTERNAL_SERVER_ERROR,
        None,
        json!({ "error": "rate-overlimit" }),
    ));

    assert!(
        adapter2
            .execute(PlatformAction::SendMessage {
                room: room.clone(),
                text: "triggers-500".into(),
                reply_to_message_id: None,
                mentions: vec![],
                media: None,
            })
            .await
            .is_err()
    );
    // Next send waits out the 30ms backoff and succeeds against mock WAHA.
    adapter2
        .execute(PlatformAction::SendMessage {
            room,
            text: "recovers".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();
    assert_eq!(mock2.calls.lock().await.len(), 2);
}

#[tokio::test]
async fn outbound_high_risk_dm_and_reaction_limits_protect_account() {
    let (base_url, mock) = spawn_mock_waha().await;
    let mut cfg = fast_outbound_config();
    cfg.dm_max_per_hour = 1;
    cfg.dm_burst = 1;
    cfg.reaction_max_per_min = 1;
    cfg.reaction_burst = 2;
    cfg.max_queue_wait = Duration::from_millis(50);

    let adapter =
        WahaAdapter::new(WahaConfig::new(base_url, None, "default", "waha-1").with_rate_limit(cfg))
            .unwrap();
    let room = RoomKey::new("waha-1", "whatsapp", "120363@g.us");

    // 1st DM succeeds; 2nd DM fast-fails without hitting WAHA.
    adapter
        .execute(PlatformAction::SendDm {
            adapter_instance_id: "waha-1".into(),
            platform: "whatsapp".into(),
            user_id: "628111@c.us".into(),
            text: "dm1".into(),
        })
        .await
        .unwrap();
    assert!(
        adapter
            .execute(PlatformAction::SendDm {
                adapter_instance_id: "waha-1".into(),
                platform: "whatsapp".into(),
                user_id: "628222@c.us".into(),
                text: "dm2".into(),
            })
            .await
            .is_err()
    );

    // 2 reactions succeed (burst=2); 3rd fast-fails without hitting WAHA.
    for i in 0..2 {
        adapter
            .execute(PlatformAction::React {
                room: room.clone(),
                message_id: format!("m{i}"),
                emoji: "👍".into(),
            })
            .await
            .unwrap();
    }
    assert!(
        adapter
            .execute(PlatformAction::React {
                room: room.clone(),
                message_id: "m2".into(),
                emoji: "👍".into(),
            })
            .await
            .is_err()
    );

    // Regular group message still succeeds.
    adapter
        .execute(PlatformAction::SendMessage {
            room,
            text: "still works".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();

    // Only 1 DM + 2 reactions + 1 group message reached mock WAHA.
    assert_eq!(mock.calls.lock().await.len(), 4);
}

#[tokio::test]
async fn outbound_typing_presence_is_optional_and_best_effort() {
    let (base_url, mock) = spawn_mock_waha().await;
    let adapter = WahaAdapter::new(
        WahaConfig::new(base_url, None, "default", "waha-1")
            .with_rate_limit(OutboundRateLimitConfig::disabled())
            .with_typing(TypingConfig {
                enabled: true,
                duration: Duration::from_millis(10),
            }),
    )
    .unwrap();
    let room = RoomKey::new("waha-1", "whatsapp", "120363@g.us");

    adapter
        .execute(PlatformAction::SendMessage {
            room: room.clone(),
            text: "hello".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();

    // Reactions do not trigger startTyping.
    adapter
        .execute(PlatformAction::React {
            room: room.clone(),
            message_id: "m1".into(),
            emoji: "🔥".into(),
        })
        .await
        .unwrap();

    // Even when /api/startTyping returns 500, SendMessage still succeeds (best-effort).
    *mock.start_typing_status.lock().await = StatusCode::INTERNAL_SERVER_ERROR;
    adapter
        .execute(PlatformAction::SendMessage {
            room,
            text: "still sent".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap();

    let calls = mock.calls.lock().await;
    let paths: Vec<&str> = calls.iter().map(|c| c.1.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/api/startTyping",
            "/api/sendText",
            "/api/reaction",
            "/api/startTyping",
            "/api/sendText",
        ]
    );
    drop(calls);

    // When /api/startTyping returns 429 and rate limiting is enabled, backoff engages and
    // aborts the follow-up /api/sendText instead of slamming WAHA.
    let (base_url2, mock2) = spawn_mock_waha().await;
    *mock2.start_typing_status.lock().await = StatusCode::TOO_MANY_REQUESTS;
    let adapter2 = WahaAdapter::new(
        WahaConfig::new(base_url2, None, "default", "waha-2")
            .with_rate_limit(fast_outbound_config())
            .with_typing(TypingConfig {
                enabled: true,
                duration: Duration::from_millis(50),
            }),
    )
    .unwrap();
    let err = adapter2
        .execute(PlatformAction::SendMessage {
            room: RoomKey::new("waha-2", "whatsapp", "120363@g.us"),
            text: "should not send after typing 429".into(),
            reply_to_message_id: None,
            mentions: vec![],
            media: None,
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("backoff"), "err was: {err}");
    let calls2 = mock2.calls.lock().await;
    assert_eq!(calls2.len(), 1);
    assert_eq!(calls2[0].1, "/api/startTyping");
}

#[tokio::test]
async fn webhook_inbound_cooldown_silently_drops_spam_without_reply_or_admin_lookup() {
    let (waha_url, mock) = spawn_mock_waha().await;
    let adapter = Arc::new(
        WahaAdapter::new(
            WahaConfig::new(waha_url, None, "default", "waha-1")
                .with_rate_limit(OutboundRateLimitConfig::disabled()),
        )
        .unwrap(),
    );
    let engine = Arc::new(MalabarEngine::new(
        Arc::new(MemoryPersistence::new()),
        Arc::new(PreBundledRegistry::new()),
        Arc::new(AllowAllPolicy),
        EngineConfig::default(),
    ));
    engine.register_adapter(adapter.clone());

    let cooldown = Arc::new(InboundCooldown::new(InboundCooldownConfig {
        enabled: true,
        user_cooldown: Duration::from_secs(60),
        user_burst: 1,
        room_cooldown: Duration::from_secs(60),
        room_burst: 3,
    }));
    let app =
        webhook_router(WebhookState::new(engine, adapter, None).with_inbound_cooldown(cooldown));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let url = format!("http://{wh_addr}/webhook");

    let send_msg = |msg_id: &str, sender: &str, body: &str| {
        let client = client.clone();
        let url = url.clone();
        let payload = json!({
            "event": "message",
            "session": "default",
            "payload": {
                "id": msg_id,
                "from": "120363@g.us",
                "participant": sender,
                "fromMe": false,
                "body": body,
                "timestamp": 1735000000
            }
        });
        async move {
            client
                .post(&url)
                .json(&payload)
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    // 1. Spammer's first `.help` goes through -> 1 admin lookup + 1 outbound reply.
    assert_eq!(send_msg("M1", "628111@c.us", ".help").await, StatusCode::OK);
    assert_eq!(*mock.group_lookups.lock().await, 1);
    assert_eq!(mock.calls.lock().await.len(), 1);

    // 2. Spammer floods 3 more `.help` messages -> all return 200 OK (silent drop), 0 new replies.
    for i in 2..=4 {
        assert_eq!(
            send_msg(&format!("M{i}"), "628111@c.us", ".help").await,
            StatusCode::OK
        );
    }
    assert_eq!(mock.calls.lock().await.len(), 1);

    // 3. Another group member is NOT blocked by spammer's dropped events.
    assert_eq!(send_msg("M5", "628222@c.us", ".help").await, StatusCode::OK);
    assert_eq!(mock.calls.lock().await.len(), 2);

    // 4. `group.v2.participants` is never throttled and invalidates admin cache.
    let part_res = client
        .post(&url)
        .json(&json!({
            "event": "group.v2.participants",
            "session": "default",
            "payload": {
                "group": { "id": "120363@g.us" },
                "type": "promote",
                "participants": [{ "id": "628333@c.us", "role": "admin" }]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(part_res.status(), StatusCode::OK);

    // 5. Third group member triggers fresh admin lookup (proving cache invalidated).
    assert_eq!(send_msg("M6", "628333@c.us", ".help").await, StatusCode::OK);
    assert_eq!(*mock.group_lookups.lock().await, 2);
    assert_eq!(mock.calls.lock().await.len(), 3);

    // 6. Fourth distinct member hits room_burst=3 and is silently dropped BEFORE admin lookup!
    let part_res2 = client
        .post(&url)
        .json(&json!({
            "event": "group.v2.participants",
            "session": "default",
            "payload": {
                "group": { "id": "120363@g.us" },
                "type": "promote",
                "participants": [{ "id": "628444@c.us", "role": "admin" }]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(part_res2.status(), StatusCode::OK);

    assert_eq!(send_msg("M7", "628444@c.us", ".help").await, StatusCode::OK);
    // Dropped before is_group_admin -> lookups stay at 2, outbound calls stay at 3!
    assert_eq!(*mock.group_lookups.lock().await, 2);
    assert_eq!(mock.calls.lock().await.len(), 3);
}
