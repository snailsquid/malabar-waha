use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use malabar_core::{
    AllowAllPolicy, CompositeRegistry, EngineConfig, IndexSource, LocalFolderRegistry,
    MalabarEngine, MarketplaceRegistry, MemoryPersistence, PersistenceAdapter, RegistryAdapter,
    SecretBox, SqlitePersistence,
};
use malabar_waha::{WahaAdapter, WahaConfig, WebhookState, webhook_router};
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
    let policy = Arc::new(AllowAllPolicy);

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

    let adapter = Arc::new(WahaAdapter::new(WahaConfig::new(
        waha_base_url,
        waha_api_key,
        waha_session,
        instance_id,
    ))?);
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

    let app = webhook_router(WebhookState {
        engine,
        adapter,
        webhook_secret,
    });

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

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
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
