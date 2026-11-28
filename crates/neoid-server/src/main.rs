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
        "audit" => audit_command().await,
        "keys" => keys_command().await,
        "healthcheck" => healthcheck::run(),
        "email-oauth2" => email_oauth2().await,
        "openapi" => {
            println!(
                "{}",
                neoid_api::openapi::json().context("cannot render OpenAPI")?
            );
            Ok(())
        }
        other => anyhow::bail!(
            "unknown command {other:?}; expected serve, migrate, cleanup, audit, \
             healthcheck, email-oauth2, keys or openapi"
        ),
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
        .with_production(config.environment.is_production())
        .with_trusted_proxies(config.security.trusted_proxies.clone())
        .with_issuer_origin(config.issuer.origin().ascii_serialization())
        .with_master_key(config.security.master_key.expose(), "NeoID")
        .with_admin_identities(config.admin.identity_ids.clone())
        .with_oidc_configured(config.issuer.as_ref(), config.security.master_key.expose())
        .await
        .context("cannot initialize the OIDC signing key")?;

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
    let backfilled = neoid_audit::AuditService::new(pool)
        .backfill_chain()
        .await
        .context("cannot backfill the audit chain")?;
    tracing::info!(backfilled, "migrations applied");
    Ok(())
}

async fn keys_command() -> Result<()> {
    telemetry::init();
    let action = std::env::args().nth(2).unwrap_or_default();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let audit = neoid_audit::AuditService::new(pool.clone());
    match action.as_str() {
        "rotate" => {
            neoid_oidc::rotate_signing_keys(pool, config.security.master_key.expose())
                .await
                .context("cannot rotate the signing keys")?;
            audit
                .record_allowed(None, None, "oidc.keys.rotated", Some("signing"), None)
                .await
                .context("cannot audit the key rotation")?;
            println!("signing keys rotated");
            Ok(())
        }
        "reencrypt" => {
            let new_master_key = new_master_key()?;
            let events = neoid_oidc::reencrypt_signing_keys(
                pool,
                config.security.master_key.expose(),
                &new_master_key,
            )
            .await
            .context("cannot re-encrypt the signing keys")?;
            audit
                .record_allowed(None, None, "oidc.master_key.rotated", Some("signing"), None)
                .await
                .context("cannot audit the master key rotation")?;
            println!("master key rotated: {events} keys re-encrypted");
            Ok(())
        }
        other => anyhow::bail!("unknown keys action {other:?}; expected rotate or reencrypt"),
    }
}

fn new_master_key() -> Result<String> {
    if let Ok(path) = std::env::var("NEOID_MASTER_KEY_NEW_FILE") {
        return std::fs::read_to_string(&path)
            .map(|value| value.trim_end().to_owned())
            .with_context(|| format!("cannot read the new master key at {path}"));
    }
    if let Ok(value) = std::env::var("NEOID_MASTER_KEY_NEW") {
        return Ok(value);
    }
    anyhow::bail!("set NEOID_MASTER_KEY_NEW_FILE or NEOID_MASTER_KEY_NEW")
}

async fn audit_command() -> Result<()> {
    telemetry::init();
    let action = std::env::args().nth(2).unwrap_or_default();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let audit = neoid_audit::AuditService::new(pool);
    match action.as_str() {
        "verify" => {
            let events = audit
                .verify_chain()
                .await
                .context("audit chain verification failed")?;
            println!("audit chain ok: {events} events");
            Ok(())
        }
        "backfill" => {
            let events = audit
                .backfill_chain()
                .await
                .context("audit chain backfill failed")?;
            println!("audit chain backfilled: {events} events");
            Ok(())
        }
        other => anyhow::bail!("unknown audit action {other:?}; expected verify or backfill"),
    }
}

/// Connects the outbound mailbox with the OAuth2 device authorization grant.
async fn email_oauth2() -> Result<()> {
    let config = load_config()?;
    let oauth2 = &config.email.oauth2;
    if !oauth2.is_configured() {
        anyhow::bail!(
            "configure [email.oauth2] client_id/tenant/client_secret or NEOID_EMAIL_OAUTH2_* first"
        );
    }
    let pool = db::connect(&config).await?;
    let flow = neoid_email::oauth2::start_device_flow(oauth2)
        .context("cannot start the device authorization")?;
    println!(
        "Abre {} e introduce el código {}",
        flow.verification_uri, flow.user_code
    );
    println!(
        "Esperando autorización (caduca en {} s)...",
        flow.expires_in
    );
    let grant = neoid_email::oauth2::wait_for_device_token(oauth2, &flow)
        .context("device authorization failed")?;
    let refresh = grant.refresh_token.ok_or_else(|| {
        anyhow::anyhow!("the provider returned no refresh token; add offline_access to the scope")
    })?;
    let service = neoid_email::EmailSettingsService::new(pool, config.security.master_key.expose());
    service
        .connect_oauth2(&refresh)
        .await
        .context("cannot store the refresh token")?;
    println!(
        "OAuth2 conectado. Configura host, usuario y remitente en Configuración → Correo \
         y envía la prueba."
    );
    Ok(())
}

async fn cleanup() -> Result<()> {
    telemetry::init();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let email_tokens = purge(
        &pool,
        "old email tokens",
        "DELETE FROM email_tokens
          WHERE (used_at IS NOT NULL AND used_at < now() - interval '7 days')
             OR expires_at < now() - interval '7 days'",
    )
    .await?;
    let sessions = purge(
        &pool,
        "expired sessions",
        "DELETE FROM sessions
          WHERE absolute_expires_at < now()
             OR idle_expires_at < now() - interval '7 days'
             OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days')",
    )
    .await?;
    let challenges = purge(
        &pool,
        "expired MFA challenges",
        "DELETE FROM mfa_challenges
          WHERE expires_at < now() - interval '1 day'
             OR (consumed_at IS NOT NULL AND consumed_at < now() - interval '1 day')",
    )
    .await?;
    let invitations = purge(
        &pool,
        "old invitations",
        "DELETE FROM organization_invitations
          WHERE expires_at < now() - interval '30 days'
             OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '30 days')
             OR (accepted_at IS NOT NULL AND accepted_at < now() - interval '30 days')",
    )
    .await?;
    let throttle = purge(
        &pool,
        "old throttle entries",
        "DELETE FROM throttle_entries WHERE updated_at < now() - interval '1 day'",
    )
    .await?;
    let authorization_requests = purge(
        &pool,
        "old authorization requests",
        "DELETE FROM authorization_requests
          WHERE expires_at < now() - interval '1 day'
             OR (completed_at IS NOT NULL AND completed_at < now() - interval '1 day')",
    )
    .await?;
    let refresh_families = purge(
        &pool,
        "old refresh token families",
        "DELETE FROM refresh_token_families f
          WHERE (f.revoked_at IS NOT NULL AND f.revoked_at < now() - interval '7 days')
             OR NOT EXISTS (
                 SELECT 1 FROM refresh_tokens rt
                  WHERE rt.family_id = f.id
                    AND rt.expires_at > now() - interval '7 days'
             )",
    )
    .await?;
    let access_token_revocations = purge(
        &pool,
        "expired access token revocations",
        "DELETE FROM access_token_revocations
          WHERE expires_at < now() - interval '7 days'",
    )
    .await?;
    tracing::info!(
        email_tokens,
        sessions,
        challenges,
        invitations,
        throttle,
        authorization_requests,
        refresh_families,
        access_token_revocations,
        "cleanup finished"
    );
    Ok(())
}

async fn purge(pool: &sqlx::PgPool, label: &str, statement: &str) -> Result<u64> {
    let result = sqlx::query(statement)
        .execute(pool)
        .await
        .with_context(|| format!("cannot purge {label}"))?;
    Ok(result.rows_affected())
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
