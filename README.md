# malabar-waha

> **Full documentation:** See the **[Malabar Wiki](https://github.com/snailsquid/malabar-core/wiki)** ([Using Malabar](https://github.com/snailsquid/malabar-core/wiki/Using-Malabar) · [Registry & Publishing](https://github.com/snailsquid/malabar-core/wiki/Registry-and-Publishing) · [Self-Hosting](https://github.com/snailsquid/malabar-core/wiki/Self-Hosting)).

WAHA (WhatsApp HTTP API, `GOWS` engine) `PlatformAdapter` and webhook bridge for [`malabar-core`](https://github.com/snailsquid/malabar-core).

## Features
- Implements `malabar_core::PlatformAdapter` over WAHA's REST API (`sendText`, `sendImage`, `sendVideo`, `sendVoice`, `sendFile`, `sendPoll`, `PUT /api/reaction`, `DELETE` message).
- Built-in **WhatsApp anti-ban safeguards** enabled by default:
  - **Outbound pacing & rate limiting**: global session GCRA token bucket, global minimum inter-send spacing, per-chat pacing (isolated across chats), and randomized human-like jitter.
  - **High-risk action caps**: dedicated strict limits for unsolicited `SendDm`, `React`, and `SendPoll` bursts (setting a cap to `0` blocks that action class).
  - **Bounded concurrency & fast-fail congestion control**: caps in-flight requests, queue depth, and queue wait time (`8s` default, staying safely inside `malabar-core`'s `15s` plugin wall-clock limit).
  - **Upstream backoff**: shared exponential backoff on HTTP `429`, `503`, or `5xx` rate-overlimit errors (honoring `Retry-After`), with post-wake rechecks so queued sends do not slam WAHA during backoff.
  - **Optional typing simulation**: opt-in best-effort `POST /api/startTyping` pause before `SendMessage`/`SendDm` (never fails delivery if unsupported).
  - **Inbound anti-spam cooldowns**: per-`(chat, user)` and per-`chat` webhook throttling that silently drops spam before group-admin lookups or plugin execution (while never throttling group membership cache invalidation).
  - **Tighter `malabar-core` `PolicyAdapter`**: `WhatsAppPolicy` lowers `max_outbound_actions` per invocation (default `4`, down from `10`) and caps scheduled jobs per plugin (default `5`).
- Receives WAHA webhooks at `POST /webhook` with constant-time HMAC-SHA512 (`X-Webhook-Hmac`) verification and normalizes `message`, `message.reaction`, and `group.v2.participants` (`join` / `leave`) into `RoomEvent`s.
- Resolves group admin status (`Sender.is_platform_admin`) via cached `GET /api/{session}/groups/{id}` lookups, invalidated automatically on `group.v2.participants` updates.
- Loads plugins from `MALABAR_MARKETPLACE_URL` (defaults to [`malabar-registry`](https://github.com/snailsquid/malabar-registry)) and/or `MALABAR_PLUGINS_DIR` (`CompositeRegistry` when both are set).

## Anti-Ban Configuration
All safeguards are enabled out of the box with conservative defaults and can be tuned via environment variables (see [`.env.example`](.env.example)):

| Env Var | Default | Description |
| --- | --- | --- |
| `WAHA_RATE_LIMIT_ENABLED` | `true` | Enable outbound pacing, rate limiting, and backoff |
| `WAHA_GLOBAL_MAX_PER_MIN` / `WAHA_GLOBAL_BURST` | `15` / `4` | Global sustained send rate & burst across the session |
| `WAHA_GLOBAL_MIN_INTERVAL_MS` | `400` | Minimum spacing between any two outbound actions |
| `WAHA_PER_CHAT_INTERVAL_MS` | `1200` | Minimum spacing between consecutive sends to the same chat |
| `WAHA_JITTER_MIN_MS` / `WAHA_JITTER_MAX_MS` | `150` / `650` | Random human-like jitter added to pacing slots |
| `WAHA_DM_MAX_PER_HOUR` / `WAHA_DM_BURST` | `10` / `2` | Strict cap on `SendDm` initiations (`0` blocks all DMs) |
| `WAHA_REACTION_MAX_PER_MIN` / `WAHA_REACTION_BURST` | `10` / `3` | Dedicated cap on `React` bursts |
| `WAHA_POLL_MAX_PER_MIN` / `WAHA_POLL_BURST` | `4` / `2` | Dedicated cap on `SendPoll` bursts |
| `WAHA_MAX_CONCURRENT_SENDS` / `WAHA_MAX_QUEUE_DEPTH` | `2` / `16` | In-flight WAHA request cap & waiting queue bound |
| `WAHA_MAX_QUEUE_WAIT_MS` | `8000` | Max queue/backoff wait before fast-fail (fits inside 15s timeout) |
| `WAHA_BACKOFF_INITIAL_MS` / `WAHA_BACKOFF_MAX_MS` | `5000` / `60000` | Exponential backoff bounds on `429`/`503`/rate-overlimit |
| `WAHA_TYPING_ENABLED` / `WAHA_TYPING_DURATION_MS` | `false` / `800` | Optional best-effort `startTyping` pause before text/media |
| `WAHA_INBOUND_COOLDOWN_ENABLED` | `true` | Enable silent-drop inbound anti-spam throttling |
| `WAHA_INBOUND_USER_COOLDOWN_MS` / `WAHA_INBOUND_USER_BURST` | `2000` / `3` | Per-`(chat, user)` inbound refill interval & burst |
| `WAHA_INBOUND_ROOM_COOLDOWN_MS` / `WAHA_INBOUND_ROOM_BURST` | `1000` / `8` | Per-`chat` inbound refill interval & burst |
| `WAHA_POLICY_MAX_OUTBOUND_ACTIONS` | `4` | Per-invocation `SandboxLimits::max_outbound_actions` |
| `WAHA_POLICY_MAX_JOBS_PER_PLUGIN` | `5` | Max scheduled jobs per `(room, plugin)` |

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
