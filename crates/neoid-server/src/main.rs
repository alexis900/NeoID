//! NeoID server binary.

mod db;
mod healthcheck;
mod telemetry;

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use neoid_api::{AppState, router};
use neoid_core::Config;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("neoid-server: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "serve".to_owned());
    match command.as_str() {
        "serve" => serve().await,
        "migrate" => migrate().await,
        "cleanup" => cleanup().await,
        "healthcheck" => healthcheck::run(),
        "openapi" => {
            println!(
                "{}",
                neoid_api::openapi::json().context("cannot render OpenAPI")?
            );
            Ok(())
        }
        other => anyhow::bail!("unknown command {other:?}; expected serve, migrate or healthcheck"),
    }
}

fn load_config() -> Result<Config> {
    let path = std::env::var("NEOID_CONFIG").unwrap_or_else(|_| "neoid.toml".to_owned());
    Config::load(&path).with_context(|| format!("invalid configuration at {path}"))
}

async fn serve() -> Result<()> {
    telemetry::init();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let email_settings =
        neoid_email::EmailSettingsService::new(pool.clone(), config.security.master_key.expose());
    let mailer: Arc<dyn neoid_identity::mailer::Mailer> =
        Arc::new(neoid_email::DynamicMailer::new(
            email_settings.clone(),
            config.email.clone(),
            config.issuer.to_string(),
        ));
    let state = AppState::with_mailer(pool, config.metrics.enabled, Arc::clone(&mailer))
        .with_email_service(email_settings, mailer)
        .with_cookie_secure(config.security.cookie_secure)
        .with_trusted_proxies(config.security.trusted_proxies.clone())
        .with_issuer_origin(config.issuer.origin().ascii_serialization())
        .with_admin_identities(config.admin.identity_ids.clone());

    state
        .admin()
        .ensure_admins(&config.admin.identity_ids)
        .await
        .context("cannot persist platform administrators")?;
    let mut administrators = config.admin.identity_ids.clone();
    administrators.extend(
        state
            .admin()
            .list_admins()
            .await
            .context("cannot load platform administrators")?,
    );
    let state = state.with_admin_identities(administrators);
    let app = router(state);

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot bind {}", config.listen))?;
    tracing::info!(
        listen = %config.listen,
        issuer = %config.issuer,
        environment = ?config.environment,
        metrics = config.metrics.enabled,
        "neoid-server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("server failed")
}

async fn migrate() -> Result<()> {
    telemetry::init();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    db::migrate(&pool).await?;
    tracing::info!("migrations applied");
    Ok(())
}

async fn cleanup() -> Result<()> {
    telemetry::init();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let result = sqlx::query(
        "DELETE FROM email_tokens
          WHERE (used_at IS NOT NULL AND used_at < now() - interval '7 days')
             OR expires_at < now() - interval '7 days'",
    )
    .execute(&pool)
    .await
    .context("cannot purge old email tokens")?;
    tracing::info!(deleted = result.rows_affected(), "cleanup finished");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
