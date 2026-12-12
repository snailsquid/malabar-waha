# AGENTS.md — malabar-waha

## Overview
`malabar-waha` is the WhatsApp `PlatformAdapter` and webhook bridge connecting **WAHA** (`devlikeapro/waha`, `GOWS` engine) to `malabar-core`.

## DevOps & Deployment
- Always coordinate with **Patric DevOps** (`bot:Patric DevOps`) for DevOps, WAHA deployment, server/container hosting, secrets, and networking.
- Reach Patric DevOps via Orca mail:
  `orca orchestration send --to "bot:Patric DevOps" --type handoff --chat new --subject "<topic>" --body-file <file> --json`

## Architecture Notes
- Outbound calls implement `malabar_core::PlatformAdapter` in `src/waha.rs` using `X-Api-Key` auth and URL-encoded path segments.
- Inbound WAHA webhooks (`POST /webhook`) are handled in `src/webhook.rs`, verified with `X-Webhook-Hmac` (HMAC-SHA512) when `WAHA_WEBHOOK_SECRET` is set, and normalized to `malabar_core::RoomEvent`.
- Group admin status (`Sender.is_platform_admin`) is cached with a short TTL and invalidated on `group.v2.participants` events.
