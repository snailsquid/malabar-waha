use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post, put},
};
use hmac::{Hmac, Mac};
use malabar_core::{
    AllowAllPolicy, AttachmentKind, EngineConfig, MalabarEngine, MemoryPersistence, OutboundMedia,
    PlatformAction, PlatformAdapter, PreBundledRegistry, RoomKey,
};
use malabar_waha::{WahaAdapter, WahaConfig, WebhookState, verify_webhook_hmac, webhook_router};
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::sync::Mutex;

type HmacSha512 = Hmac<Sha512>;

type RecordedCall = (String, String, Option<String>, Value);

#[derive(Default, Clone)]
struct MockWahaState {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    group_lookups: Arc<Mutex<usize>>,
    session_exists: Arc<Mutex<bool>>,
}

async fn spawn_mock_waha() -> (String, MockWahaState) {
    let state = MockWahaState::default();
    let app = Router::new()
        .route(
            "/api/sendText",
            post(|State(s): State<MockWahaState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(ToString::to_string);
                s.calls.lock().await.push(("POST".into(), "/api/sendText".into(), key, body));
                (StatusCode::OK, Json(json!({ "id": "true_chat_sent1" })))
            }),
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
    let adapter = WahaAdapter::new(WahaConfig::new(
        base_url,
        Some("secret-api-key".into()),
        "default",
        "waha-1",
    ))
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
        WahaAdapter::new(WahaConfig::new(
            waha_url,
            Some("api-key".into()),
            "default",
            "waha-1",
        ))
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
    let app = webhook_router(WebhookState {
        engine,
        adapter,
        webhook_secret: Some(webhook_secret.into()),
    });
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

    // 2. Signed group admin `!prefix ?` triggers admin lookup + outbound reply via WAHA.
    let payload = serde_json::to_vec(&json!({
        "event": "message",
        "session": "default",
        "payload": {
            "id": "false_120363@g.us_MSG1",
            "from": "120363@g.us",
            "participant": "628111@c.us",
            "fromMe": false,
            "body": "!prefix ?",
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
