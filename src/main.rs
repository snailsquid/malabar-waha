use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use malabar_core::{
    CompositeRegistry, EngineConfig, IndexSource, LocalFolderRegistry, MalabarEngine,
    MarketplaceRegistry, MemoryPersistence, PersistenceAdapter, RegistryAdapter, SecretBox,
    SqlitePersistence,
};
use malabar_waha::{
    InboundCooldown, InboundCooldownConfig, OutboundRateLimitConfig, TypingConfig, WahaAdapter,
    WahaConfig, WebhookState, WhatsAppPolicy, WhatsAppPolicyConfig, webhook_router,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_MARKETPLACE_URL: &str =
    "https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let waha_base_url = env_or("WAHA_BASE_URL", "http://127.0.0.1:3000");
    let waha_api_key = env_opt("WAHA_API_KEY");
    let waha_session = env_or("WAHA_SESSION", "default");
    let instance_id = env_or("ADAPTER_INSTANCE_ID", &format!("waha-{waha_session}"));
    let webhook_secret = env_opt("WAHA_WEBHOOK_SECRET");
    let webhook_public_url = env_opt("WAHA_WEBHOOK_PUBLIC_URL");
    let bind_addr = env_or("BIND_ADDR", "0.0.0.0:8080");
    let db_path = env_or("MALABAR_DB", ".malabar-waha.db");
    let plugins_dir = env_opt("MALABAR_PLUGINS_DIR").map(PathBuf::from);
    let marketplace_url = env_opt("MALABAR_MARKETPLACE_URL");
    let cache_dir = PathBuf::from(env_or("MALABAR_CACHE_DIR", ".malabar-cache"));
    let secret_key = env_opt("MALABAR_SECRET_KEY");
    let host_admins = parse_host_admins(&env_or("MALABAR_HOST_ADMINS", ""));

    if webhook_secret.is_none() {
        warn!("WAHA_WEBHOOK_SECRET is unset; incoming webhooks will NOT be HMAC-verified");
    }

    let persistence: Arc<dyn PersistenceAdapter> = if db_path == ":memory:" {
        Arc::new(MemoryPersistence::new())
    } else {
        if let Some(parent) = PathBuf::from(&db_path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        Arc::new(SqlitePersistence::open(&db_path)?)
    };

    let (registry, registry_summary) = build_registry(
        plugins_dir.as_deref(),
        marketplace_url.as_deref(),
        &cache_dir,
    )
    .await?;
    info!(registry = %registry_summary, "initialized plugin registry");
    let rate_limit_cfg = load_outbound_rate_limit_config();
    let typing_cfg = load_typing_config();
    let inbound_cooldown_cfg = load_inbound_cooldown_config();
    let policy_cfg = load_policy_config();

    if !rate_limit_cfg.enabled {
        warn!("WAHA_RATE_LIMIT_ENABLED=false; outbound anti-ban pacing & rate limiting DISABLED");
    }
    if !inbound_cooldown_cfg.enabled {
        warn!("WAHA_INBOUND_COOLDOWN_ENABLED=false; inbound anti-spam cooldowns DISABLED");
    }
    info!(
        outbound_enabled = rate_limit_cfg.enabled,
        global_max_per_min = rate_limit_cfg.global_max_per_min,
        global_burst = rate_limit_cfg.global_burst,
        per_chat_interval_ms = rate_limit_cfg.per_chat_interval.as_millis() as u64,
        dm_max_per_hour = rate_limit_cfg.dm_max_per_hour,
        max_queue_wait_ms = rate_limit_cfg.max_queue_wait.as_millis() as u64,
        typing_enabled = typing_cfg.enabled,
        inbound_cooldown_enabled = inbound_cooldown_cfg.enabled,
        policy_max_outbound_actions = policy_cfg.max_outbound_actions,
        policy_max_jobs_per_plugin = policy_cfg.max_jobs_per_plugin,
        "initialized WhatsApp anti-ban safeguards"
    );

    let policy = Arc::new(WhatsAppPolicy::new(policy_cfg));

    let secrets = match secret_key {
        Some(pass) => Some(SecretBox::from_passphrase(&pass)?),
        None => {
            warn!("MALABAR_SECRET_KEY is unset; generating ephemeral master key for this run");
            None
        }
    };

    let engine = Arc::new(MalabarEngine::new(
        persistence,
        registry,
        policy,
        EngineConfig {
            host_admins,
            secrets,
        },
    ));

    let adapter = Arc::new(WahaAdapter::new(
        WahaConfig::new(waha_base_url, waha_api_key, waha_session, instance_id)
            .with_rate_limit(rate_limit_cfg)
            .with_typing(typing_cfg),
    )?);
    if let Some(url) = webhook_public_url.as_deref() {
        adapter
            .ensure_session_webhook(url, webhook_secret.as_deref())
            .await?;
        info!(%url, session = adapter.session(), "registered WAHA session webhook");
    }
    engine.register_adapter(adapter.clone());
    if let Err(e) = engine.check_all_upgrades().await {
        warn!(error = %e, "startup plugin upgrade check failed");
    }

    let (shutdown_tx, sched_handle) = engine.spawn_scheduler(Duration::from_secs(1));

    let app = webhook_router(
        WebhookState::new(engine, adapter, webhook_secret)
            .with_inbound_cooldown(Arc::new(InboundCooldown::new(inbound_cooldown_cfg))),
    );

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    info!(%bind_addr, "malabar-waha listening for WAHA webhooks at POST /webhook");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    let _ = shutdown_tx.send(true);
    let _ = sched_handle.await;
    Ok(())
}

fn parse_host_admins(raw: &str) -> HashSet<(String, String)> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|entry| {
            let jid = if entry.contains('@') {
                entry.to_string()
            } else {
                format!("{entry}@c.us")
            };
            ("whatsapp".to_string(), jid)
        })
        .collect()
}

fn parse_index_source(src: &str) -> IndexSource {
    if src.contains("://") {
        IndexSource::Url(src.to_string())
    } else {
        IndexSource::File(PathBuf::from(src))
    }
}

async fn build_registry(
    plugins_dir: Option<&std::path::Path>,
    marketplace_url: Option<&str>,
    cache_dir: &std::path::Path,
) -> Result<(Arc<dyn RegistryAdapter>, String), Box<dyn std::error::Error>> {
    let effective_market = match marketplace_url {
        Some(v) if v.eq_ignore_ascii_case("none") => None,
        Some(v) => Some(v),
        None if plugins_dir.is_none() => Some(DEFAULT_MARKETPLACE_URL),
        None => None,
    };

    let market: Option<(Arc<dyn RegistryAdapter>, String)> = match effective_market {
        Some(src) => {
            let reg = Arc::new(MarketplaceRegistry::new(parse_index_source(src), cache_dir));
            reg.reload().await?;
            let summary = format!("marketplace ({src}, cache: {})", cache_dir.display());
            Some((reg, summary))
        }
        None => None,
    };

    let local: Option<(Arc<dyn RegistryAdapter>, String)> = match plugins_dir {
        Some(dir) => {
            if !dir.exists() {
                std::fs::create_dir_all(dir)?;
            }
            let reg = Arc::new(LocalFolderRegistry::new(dir)?);
            Some((reg, dir.display().to_string()))
        }
        None => None,
    };

    match (local, market) {
        (Some((l, l_desc)), Some((m, m_desc))) => Ok((
            Arc::new(CompositeRegistry::new(vec![l, m])),
            format!("{l_desc} + {m_desc}"),
        )),
        (Some((l, l_desc)), None) => Ok((l, l_desc)),
        (None, Some((m, m_desc))) => Ok((m, m_desc)),
        (None, None) => Err(
            "no plugin registry configured (set MALABAR_MARKETPLACE_URL or MALABAR_PLUGINS_DIR)"
                .into(),
        ),
    }
}

fn load_outbound_rate_limit_config() -> OutboundRateLimitConfig {
    let d = OutboundRateLimitConfig::default();
    let jitter_min = Duration::from_millis(env_u64(
        "WAHA_JITTER_MIN_MS",
        d.jitter_min.as_millis() as u64,
    ));
    let mut jitter_max = Duration::from_millis(env_u64(
        "WAHA_JITTER_MAX_MS",
        d.jitter_max.as_millis() as u64,
    ));
    if jitter_max < jitter_min {
        warn!(
            jitter_min_ms = jitter_min.as_millis() as u64,
            jitter_max_ms = jitter_max.as_millis() as u64,
            "WAHA_JITTER_MAX_MS < WAHA_JITTER_MIN_MS; clamping max to min"
        );
        jitter_max = jitter_min;
    }

    let backoff_initial = Duration::from_millis(env_u64(
        "WAHA_BACKOFF_INITIAL_MS",
        d.backoff_initial.as_millis() as u64,
    ));
    let mut backoff_max = Duration::from_millis(env_u64(
        "WAHA_BACKOFF_MAX_MS",
        d.backoff_max.as_millis() as u64,
    ));
    if backoff_max < backoff_initial {
        warn!(
            backoff_initial_ms = backoff_initial.as_millis() as u64,
            backoff_max_ms = backoff_max.as_millis() as u64,
            "WAHA_BACKOFF_MAX_MS < WAHA_BACKOFF_INITIAL_MS; clamping max to initial"
        );
        backoff_max = backoff_initial;
    }

    OutboundRateLimitConfig {
        enabled: env_bool("WAHA_RATE_LIMIT_ENABLED", d.enabled),
        global_max_per_min: env_u32("WAHA_GLOBAL_MAX_PER_MIN", d.global_max_per_min),
        global_burst: env_u32("WAHA_GLOBAL_BURST", d.global_burst),
        global_min_interval: Duration::from_millis(env_u64(
            "WAHA_GLOBAL_MIN_INTERVAL_MS",
            d.global_min_interval.as_millis() as u64,
        )),
        per_chat_interval: Duration::from_millis(env_u64(
            "WAHA_PER_CHAT_INTERVAL_MS",
            d.per_chat_interval.as_millis() as u64,
        )),
        jitter_min,
        jitter_max,
        dm_max_per_hour: env_u32("WAHA_DM_MAX_PER_HOUR", d.dm_max_per_hour),
        dm_burst: env_u32("WAHA_DM_BURST", d.dm_burst),
        reaction_max_per_min: env_u32("WAHA_REACTION_MAX_PER_MIN", d.reaction_max_per_min),
        reaction_burst: env_u32("WAHA_REACTION_BURST", d.reaction_burst),
        poll_max_per_min: env_u32("WAHA_POLL_MAX_PER_MIN", d.poll_max_per_min),
        poll_burst: env_u32("WAHA_POLL_BURST", d.poll_burst),
        max_concurrent: env_usize("WAHA_MAX_CONCURRENT_SENDS", d.max_concurrent).max(1),
        max_queue_depth: env_usize("WAHA_MAX_QUEUE_DEPTH", d.max_queue_depth).max(1),
        max_queue_wait: Duration::from_millis(env_u64(
            "WAHA_MAX_QUEUE_WAIT_MS",
            d.max_queue_wait.as_millis() as u64,
        )),
        backoff_initial,
        backoff_max,
    }
}

fn load_typing_config() -> TypingConfig {
    let d = TypingConfig::default();
    TypingConfig {
        enabled: env_bool("WAHA_TYPING_ENABLED", d.enabled),
        duration: Duration::from_millis(env_u64(
            "WAHA_TYPING_DURATION_MS",
            d.duration.as_millis() as u64,
        )),
    }
}

fn load_inbound_cooldown_config() -> InboundCooldownConfig {
    let d = InboundCooldownConfig::default();
    InboundCooldownConfig {
        enabled: env_bool("WAHA_INBOUND_COOLDOWN_ENABLED", d.enabled),
        user_cooldown: Duration::from_millis(env_u64(
            "WAHA_INBOUND_USER_COOLDOWN_MS",
            d.user_cooldown.as_millis() as u64,
        )),
        user_burst: env_u32("WAHA_INBOUND_USER_BURST", d.user_burst),
        room_cooldown: Duration::from_millis(env_u64(
            "WAHA_INBOUND_ROOM_COOLDOWN_MS",
            d.room_cooldown.as_millis() as u64,
        )),
        room_burst: env_u32("WAHA_INBOUND_ROOM_BURST", d.room_burst),
    }
}

fn load_policy_config() -> WhatsAppPolicyConfig {
    let d = WhatsAppPolicyConfig::default();
    WhatsAppPolicyConfig {
        max_outbound_actions: env_usize("WAHA_POLICY_MAX_OUTBOUND_ACTIONS", d.max_outbound_actions)
            .max(1),
        max_jobs_per_plugin: env_usize("WAHA_POLICY_MAX_JOBS_PER_PLUGIN", d.max_jobs_per_plugin),
    }
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match env_opt(key) {
        None => default,
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => {
                warn!(env = key, value = %v, default, "invalid boolean env var; using default");
                default
            }
        },
    }
}

fn env_u32(key: &str, default: u32) -> u32 {
    match env_opt(key) {
        None => default,
        Some(v) => v.trim().parse().unwrap_or_else(|_| {
            warn!(env = key, value = %v, default, "invalid u32 env var; using default");
            default
        }),
    }
}

fn env_u64(key: &str, default: u64) -> u64 {
    match env_opt(key) {
        None => default,
        Some(v) => v.trim().parse().unwrap_or_else(|_| {
            warn!(env = key, value = %v, default, "invalid u64 env var; using default");
            default
        }),
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    match env_opt(key) {
        None => default,
        Some(v) => v.trim().parse().unwrap_or_else(|_| {
            warn!(env = key, value = %v, default, "invalid usize env var; using default");
            default
        }),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_admins_normalizes_digits_and_preserves_jids() {
        let admins = parse_host_admins("6282128383086, 111111111@lid , 628999@c.us, ");
        assert!(admins.contains(&("whatsapp".into(), "6282128383086@c.us".into())));
        assert!(admins.contains(&("whatsapp".into(), "111111111@lid".into())));
        assert!(admins.contains(&("whatsapp".into(), "628999@c.us".into())));
        assert_eq!(admins.len(), 3);
    }
}
