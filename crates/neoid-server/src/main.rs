//! NeoID server binary.

mod db;
mod healthcheck;
mod telemetry;

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use neoid_api::{AppState, router};
use neoid_core::Config;
use neoid_core::crypto::{CURRENT_CRYPTO_VERSION, supports_crypto_version};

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
        "admin" => admin_command().await,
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
            "unknown command {other:?}; expected serve, migrate, cleanup, admin, audit, \
             healthcheck, email-oauth2, keys or openapi"
        ),
    }
}

fn load_config() -> Result<Config> {
    let path = std::env::var("NEOID_CONFIG").unwrap_or_else(|_| "neoid.toml".to_owned());
    Config::load(&path).with_context(|| format!("invalid configuration at {path}"))
}

async fn check_key_versions(
    pool: &sqlx::PgPool,
    ring: &neoid_core::MasterKeyRing,
    allow_legacy: bool,
) -> Result<()> {
    // A NULL ciphertext carries no key material. Its version columns are kept
    // only as bookkeeping and must never require the previous key.
    for (table, column, stored) in [
        (
            "totp_factors",
            "secret_key_version",
            "secret_ciphertext IS NOT NULL",
        ),
        (
            "email_settings",
            "password_key_version",
            "password_ciphertext IS NOT NULL",
        ),
        (
            "email_settings",
            "oauth2_refresh_key_version",
            "oauth2_refresh_ciphertext IS NOT NULL",
        ),
        (
            "signing_keys",
            "key_version",
            "private_key_ciphertext IS NOT NULL",
        ),
    ] {
        let versions: Vec<i16> = sqlx::query_scalar(&format!(
            "SELECT DISTINCT {column} FROM {table} WHERE {stored}"
        ))
        .fetch_all(pool)
        .await
        .with_context(|| format!("cannot read {table}.{column}"))?;
        for version in versions {
            ring.key_for(version)
                .with_context(|| format!("{table}.{column} uses master key version {version}"))?;
        }
    }
    for (table, column, stored) in [
        (
            "totp_factors",
            "secret_crypto_version",
            "secret_ciphertext IS NOT NULL",
        ),
        (
            "email_settings",
            "password_crypto_version",
            "password_ciphertext IS NOT NULL",
        ),
        (
            "email_settings",
            "oauth2_refresh_crypto_version",
            "oauth2_refresh_ciphertext IS NOT NULL",
        ),
        (
            "signing_keys",
            "crypto_version",
            "private_key_ciphertext IS NOT NULL",
        ),
    ] {
        let versions: Vec<i16> = sqlx::query_scalar(&format!(
            "SELECT DISTINCT {column} FROM {table} WHERE {stored}"
        ))
        .fetch_all(pool)
        .await
        .with_context(|| format!("cannot read {table}.{column}"))?;
        for version in versions {
            if !supports_crypto_version(version) {
                anyhow::bail!(
                    "{table}.{column} uses unsupported ciphertext format version {version}"
                );
            }
            if version < CURRENT_CRYPTO_VERSION {
                if !allow_legacy {
                    anyhow::bail!(
                        "{table}.{column} uses legacy ciphertext format {version};                          run `keys reencrypt` or set NEOID_ALLOW_LEGACY_CRYPTO=1 for a                          temporary grace window"
                    );
                }
                tracing::warn!(
                    table,
                    column,
                    version,
                    "legacy ciphertext format accepted by grace flag"
                );
            }
        }
    }
    Ok(())
}

async fn probe_key_material(pool: &sqlx::PgPool, ring: &neoid_core::MasterKeyRing) -> Result<()> {
    // Decrypt every store before opening the listener: version checks catch a
    // missing previous key, while a full decrypt catches wrong key material
    // with the same version. Legacy rows are rejected by check_key_versions
    // unless the explicit grace flag is set.
    neoid_authn::verify_totp_secrets(pool, ring)
        .await
        .context("the configured master key cannot decrypt the TOTP secrets")?;
    neoid_email::verify_credentials(pool, ring)
        .await
        .context("the configured master key cannot decrypt the email credentials")?;
    neoid_oidc::verify_signing_keys(pool.clone(), ring.clone())
        .await
        .context("the configured master key cannot decrypt the signing keys")?;
    Ok(())
}

async fn serve() -> Result<()> {
    telemetry::init();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let ring = config.security.key_ring();
    let allow_legacy = std::env::var("NEOID_ALLOW_LEGACY_CRYPTO")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "yes"));
    check_key_versions(&pool, &ring, allow_legacy)
        .await
        .context("cannot resolve encrypted data with the configured master keys")?;
    probe_key_material(&pool, &ring)
        .await
        .context("the configured master keys cannot decrypt the stored data")?;
    let email_settings = neoid_email::EmailSettingsService::new(pool.clone(), ring.clone());
    let mailer: Arc<dyn neoid_identity::mailer::Mailer> =
        Arc::new(neoid_email::DynamicMailer::new(
            email_settings.clone(),
            config.email.clone(),
            config.issuer.to_string(),
        ));
    let avatar_store =
        neoid_identity::AvatarStore::new(&config.avatar.directory, config.avatar.max_bytes)
            .with_context(|| {
                format!(
                    "cannot create the avatar directory at {}",
                    config.avatar.directory.display()
                )
            })?;
    let mut state = AppState::with_mailer(pool, config.metrics.enabled, Arc::clone(&mailer))
        .with_email_service(email_settings, mailer)
        .with_cookie_secure(config.security.cookie_secure)
        .with_production(config.environment.is_production())
        .with_trusted_proxies(config.security.trusted_proxies.clone())
        .with_issuer_origin(config.issuer.origin().ascii_serialization())
        .with_key_ring(ring.clone(), "NeoID")
        .with_oidc_configured(config.issuer.as_ref(), ring)
        .await
        .context("cannot initialize the OIDC signing key")?
        .with_webauthn(&config.webauthn)
        .context("cannot initialize WebAuthn")?
        .with_avatar_store(avatar_store);
    let gateway_tokens = {
        let mut tokens = Vec::new();
        if !config.email.gateway_tokens.is_empty() {
            for entry in config.email.gateway_tokens.expose().split(',') {
                if let Some((service, token)) = entry.trim().split_once('=') {
                    tokens.push((
                        service.trim().to_owned(),
                        neoid_core::config::Secret::new(token.trim()),
                    ));
                }
            }
        } else if !config.email.gateway_token.is_empty() {
            tokens.push(("default".to_owned(), config.email.gateway_token.clone()));
        }
        tokens
    };
    if !gateway_tokens.is_empty() {
        state = state.with_mail_gateway_tokens(gateway_tokens, config.email.gateway_rate_limit);
    }
    let gateway_senders = {
        let mut senders = HashMap::new();
        for entry in config.email.gateway_senders.expose().split(',') {
            if let Some((service, name)) = entry.trim().split_once('=') {
                let service = service.trim();
                let name = neoid_email::sanitize_from_name(name);
                if !service.is_empty() && !name.is_empty() {
                    senders.insert(service.to_owned(), name);
                }
            }
        }
        senders
    };
    if !gateway_senders.is_empty() {
        state = state.with_mail_gateway_senders(gateway_senders);
    }

    state
        .admin()
        .ensure_admins(&config.admin.identity_ids)
        .await
        .context("cannot persist platform administrators")?;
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

async fn admin_command() -> Result<()> {
    telemetry::init();
    let action = std::env::args().nth(2).unwrap_or_default();
    match action.as_str() {
        "reset-mfa" => {
            let value = std::env::args()
                .nth(3)
                .context("admin reset-mfa requires an identity UUID")?;
            let identity_id =
                sqlx::types::Uuid::parse_str(&value).context("the identity UUID is invalid")?;
            let mut reason = "operator break-glass".to_owned();
            let mut request_id = sqlx::types::Uuid::now_v7().to_string();
            let mut args = std::env::args().skip(4);
            while let Some(argument) = args.next() {
                match argument.as_str() {
                    "--reason" => {
                        reason = args.next().context("--reason requires a value")?;
                    }
                    "--request-id" => {
                        let value = args.next().context("--request-id requires a UUID")?;
                        sqlx::types::Uuid::parse_str(&value)
                            .context("--request-id must be a UUID")?;
                        request_id = value;
                    }
                    other => anyhow::bail!(
                        "unknown argument {other:?}; expected --reason or --request-id"
                    ),
                }
            }
            let reason = reason.trim();
            if reason.is_empty() || reason.chars().count() > 500 {
                anyhow::bail!("--reason must contain between 1 and 500 characters");
            }
            let config = load_config()?;
            let environment = format!("{:?}", config.environment);
            let host = operator_host();
            let pool = db::connect(&config).await?;
            let ring = config.security.key_ring();
            let context = neoid_authn::OperatorContext {
                host: &host,
                environment: &environment,
                reason,
                request_id: &request_id,
            };
            let revoked = neoid_authn::reset_mfa_for_operator(pool, ring, identity_id, &context)
                .await
                .context("cannot reset MFA for the identity")?;
            println!(
                "mfa reset for {identity_id}; revoked sessions: {revoked}; operation: {request_id}"
            );
            Ok(())
        }
        other => anyhow::bail!("unknown admin action {other:?}; expected reset-mfa"),
    }
}

fn operator_host() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

async fn keys_command() -> Result<()> {
    telemetry::init();
    let action = std::env::args().nth(2).unwrap_or_default();
    let config = load_config()?;
    let pool = db::connect(&config).await?;
    let ring = config.security.key_ring();
    let audit = neoid_audit::AuditService::new(pool.clone());
    match action.as_str() {
        "rotate" => {
            neoid_oidc::rotate_signing_keys(pool, ring)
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
            let target = target_version()?;
            rotate_master_key(&pool, &ring, target, &audit).await
        }
        "verify" => verify_master_key(&pool, &ring, &audit).await,
        other => {
            anyhow::bail!("unknown keys action {other:?}; expected rotate, reencrypt or verify")
        }
    }
}

fn target_version() -> Result<Option<i16>> {
    let mut args = std::env::args().skip(3);
    match args.next() {
        None => Ok(None),
        Some(flag) if flag == "--target-version" => {
            let value = args
                .next()
                .context("--target-version requires a master key version")?;
            let version: i16 = value
                .parse()
                .context("--target-version must be an integer")?;
            Ok(Some(version))
        }
        Some(other) => anyhow::bail!("unknown argument {other:?}; expected --target-version"),
    }
}

async fn rotate_master_key(
    pool: &sqlx::PgPool,
    ring: &neoid_core::MasterKeyRing,
    target: Option<i16>,
    audit: &neoid_audit::AuditService,
) -> Result<()> {
    check_key_versions(pool, ring, true)
        .await
        .context("cannot resolve encrypted data with the configured master keys")?;
    let target_version = target.unwrap_or_else(|| ring.active_version());
    let from_version = if target_version == ring.active_version() {
        ring.previous_version().unwrap_or(ring.active_version())
    } else {
        ring.active_version()
    };
    let started = serde_json::json!({
        "from_version": from_version,
        "to_version": target_version,
    });
    audit
        .record_allowed_with_metadata(
            None,
            None,
            "crypto.master_key.rotation.started",
            Some("master_key"),
            None,
            &started,
        )
        .await
        .context("cannot audit the start of the master key rotation")?;

    let result = async {
        let signing =
            neoid_oidc::reencrypt_signing_keys(pool.clone(), ring.clone(), Some(target_version))
                .await
                .context("cannot re-encrypt the signing keys")?;
        let totp = neoid_authn::reencrypt_totp_secrets(pool, ring, target_version, 100)
            .await
            .context("cannot re-encrypt the TOTP secrets")?;
        let email = neoid_email::reencrypt_credentials(pool, ring, target_version)
            .await
            .context("cannot re-encrypt the email credentials")?;
        Ok::<_, anyhow::Error>((signing, totp, email))
    }
    .await;

    match result {
        Ok((signing, totp, email)) => {
            // SKIP LOCKED may leave a row locked by a concurrent request. Do
            // not report success until every store verifies at the target.
            let verification_ring = if target_version == ring.active_version() {
                ring.clone()
            } else {
                neoid_core::MasterKeyRing::single(
                    target_version,
                    ring.key_for(target_version)?.to_owned(),
                )
            };
            neoid_oidc::verify_signing_keys(pool.clone(), verification_ring.clone())
                .await
                .context("rotation left signing keys pending")?;
            neoid_authn::verify_totp_secrets(pool, &verification_ring)
                .await
                .context("rotation left TOTP secrets pending")?;
            neoid_email::verify_credentials(pool, &verification_ring)
                .await
                .context("rotation left email credentials pending")?;
            let completed = serde_json::json!({
                "from_version": from_version,
                "to_version": target_version,
                "signing_keys": signing,
                "totp_secrets": totp,
                "email_credentials": email,
            });
            audit
                .record_allowed_with_metadata(
                    None,
                    None,
                    "crypto.master_key.rotation.completed",
                    Some("master_key"),
                    None,
                    &completed,
                )
                .await
                .context("cannot audit the master key rotation")?;
            println!(
                "master key rotated to version {target_version}: \
                 {signing} signing keys, {totp} TOTP secrets, {email} email credentials"
            );
            Ok(())
        }
        Err(error) => {
            let failed = serde_json::json!({ "to_version": target_version });
            let _ = audit
                .record_allowed_with_metadata(
                    None,
                    None,
                    "crypto.master_key.rotation.failed",
                    Some("master_key"),
                    None,
                    &failed,
                )
                .await;
            Err(error)
        }
    }
}

async fn verify_master_key(
    pool: &sqlx::PgPool,
    ring: &neoid_core::MasterKeyRing,
    audit: &neoid_audit::AuditService,
) -> Result<()> {
    let result = async {
        let signing = neoid_oidc::verify_signing_keys(pool.clone(), ring.clone())
            .await
            .context("signing key verification failed")?;
        let totp = neoid_authn::verify_totp_secrets(pool, ring)
            .await
            .context("TOTP secret verification failed")?;
        let email = neoid_email::verify_credentials(pool, ring)
            .await
            .context("email credential verification failed")?;
        Ok::<_, anyhow::Error>((signing, totp, email))
    }
    .await;

    match result {
        Ok((signing, totp, email)) => {
            let completed = serde_json::json!({
                "signing_keys": signing,
                "totp_secrets": totp,
                "email_credentials": email,
            });
            audit
                .record_allowed_with_metadata(
                    None,
                    None,
                    "crypto.master_key.verification.completed",
                    Some("master_key"),
                    None,
                    &completed,
                )
                .await
                .context("cannot audit the master key verification")?;
            println!(
                "master key verified: {signing} signing keys, {totp} TOTP secrets, \
                 {email} email credentials"
            );
            Ok(())
        }
        Err(error) => {
            let _ = audit
                .record_allowed(
                    None,
                    None,
                    "crypto.master_key.verification.failed",
                    Some("master_key"),
                    None,
                )
                .await;
            Err(error)
        }
    }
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
    let service = neoid_email::EmailSettingsService::new(pool, config.security.key_ring());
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

#[allow(clippy::too_many_lines)]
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
    let webauthn_challenges = purge(
        &pool,
        "expired WebAuthn challenges",
        "DELETE FROM webauthn_challenges
          WHERE expires_at < now() - interval '1 day'
             OR (consumed_at IS NOT NULL AND consumed_at < now() - interval '1 day')
             OR (mfa_challenge_id IS NOT NULL AND NOT EXISTS (
                 SELECT 1 FROM mfa_challenges c WHERE c.id = webauthn_challenges.mfa_challenge_id
             ))",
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
    let totp_factors = purge(
        &pool,
        "disabled TOTP factors",
        "DELETE FROM totp_factors
          WHERE disabled_at IS NOT NULL AND disabled_at < now() - interval '30 days'",
    )
    .await?;
    let signing_keys = purge(
        &pool,
        "retired signing keys",
        "DELETE FROM signing_keys
          WHERE status = 'retired' AND retired_at < now() - interval '30 days'",
    )
    .await?;
    tracing::info!(
        email_tokens,
        sessions,
        challenges,
        webauthn_challenges,
        invitations,
        throttle,
        authorization_requests,
        refresh_families,
        access_token_revocations,
        totp_factors,
        signing_keys,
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

#[cfg(test)]
mod tests {
    use super::check_key_versions;
    use neoid_core::MasterKeyRing;
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn null_email_pairs_do_not_require_the_previous_key() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("DELETE FROM email_settings")
            .execute(&pool)
            .await
            .expect("reset");
        sqlx::query("DELETE FROM totp_factors")
            .execute(&pool)
            .await
            .expect("reset factors");
        sqlx::query("DELETE FROM signing_keys")
            .execute(&pool)
            .await
            .expect("reset signing keys");
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, password_key_version, password_crypto_version,
                 oauth2_refresh_key_version, oauth2_refresh_crypto_version)
             VALUES (true, 'discard', 'password', 1, 1, 1, 1)",
        )
        .execute(&pool)
        .await
        .expect("settings");
        let current = MasterKeyRing::single(2, "new-key");
        check_key_versions(&pool, &current, false)
            .await
            .expect("null pairs do not need a key");

        sqlx::query(
            "UPDATE email_settings SET
                password_ciphertext = decode('00', 'hex'),
                password_nonce = decode('000000000000000000000000', 'hex'),
                password_key_version = 1, password_crypto_version = 1",
        )
        .execute(&pool)
        .await
        .expect("ciphertext");
        assert!(
            check_key_versions(&pool, &current, false).await.is_err(),
            "a stored ciphertext from v1 must require the previous key"
        );
        let previous = MasterKeyRing::new(2, "new-key".into(), Some((1, "old-key".into())));
        check_key_versions(&pool, &previous, true)
            .await
            .expect("previous key resolves the stored ciphertext");
        sqlx::query("DELETE FROM email_settings")
            .execute(&pool)
            .await
            .expect("cleanup");
    }
}
