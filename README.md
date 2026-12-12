# malabar-waha

> **Full documentation:** See the **[Malabar Wiki](https://github.com/snailsquid/malabar-core/wiki)** ([Using Malabar](https://github.com/snailsquid/malabar-core/wiki/Using-Malabar) · [Registry & Publishing](https://github.com/snailsquid/malabar-core/wiki/Registry-and-Publishing) · [Self-Hosting](https://github.com/snailsquid/malabar-core/wiki/Self-Hosting)).

WAHA (WhatsApp HTTP API, `GOWS` engine) `PlatformAdapter` and webhook bridge for [`malabar-core`](https://github.com/snailsquid/malabar-core).

## Features
- Implements `malabar_core::PlatformAdapter` over WAHA's REST API (`sendText`, `sendImage`, `sendVideo`, `sendVoice`, `sendFile`, `sendPoll`, `PUT /api/reaction`, `DELETE` message).
- Receives WAHA webhooks at `POST /webhook` with constant-time HMAC-SHA512 (`X-Webhook-Hmac`) verification and normalizes `message`, `message.reaction`, and `group.v2.participants` (`join` / `leave`) into `RoomEvent`s.
- Resolves group admin status (`Sender.is_platform_admin`) via cached `GET /api/{session}/groups/{id}` lookups, invalidated automatically on `group.v2.participants` updates.
- Loads plugins from `MALABAR_MARKETPLACE_URL` (defaults to [`malabar-registry`](https://github.com/snailsquid/malabar-registry)) and/or `MALABAR_PLUGINS_DIR` (`CompositeRegistry` when both are set).

## Quickstart
1. Copy `.env.example` and set the WAHA URL, API key, and webhook HMAC secret provided by **Patric DevOps**:
   ```sh
   set -a && source .env && set +a
   cargo run
   ```
2. Point WAHA's session webhook at `http://<adapter-host>:8080/webhook` for events:
   `message`, `message.reaction`, `group.v2.join`, `group.v2.leave`, `group.v2.participants`.

## Development
```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```
