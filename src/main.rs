use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use malabar_core::{
    AllowAllPolicy, EngineConfig, LocalFolderRegistry, MalabarEngine, MemoryPersistence,
    PersistenceAdapter, SecretBox, SqlitePersistence,
};
use malabar_waha::{WahaAdapter, WahaConfig, WebhookState, webhook_router};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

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
    let plugins_dir = PathBuf::from(env_or("MALABAR_PLUGINS_DIR", "./plugins"));
    let secret_key = env_opt("MALABAR_SECRET_KEY");
    let host_admins: HashSet<String> = env_or("MALABAR_HOST_ADMINS", "")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    if webhook_secret.is_none() {
        warn!("WAHA_WEBHOOK_SECRET is unset; incoming webhooks will NOT be HMAC-verified");
    }

    let persistence: Arc<dyn PersistenceAdapter> = if db_path == ":memory:" {
        Arc::new(MemoryPersistence::new())
    } else {
        Arc::new(SqlitePersistence::open(&db_path)?)
    };

    if !plugins_dir.exists() {
        std::fs::create_dir_all(&plugins_dir)?;
    }
    let registry = Arc::new(LocalFolderRegistry::new(&plugins_dir)?);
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
