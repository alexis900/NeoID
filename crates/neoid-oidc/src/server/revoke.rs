//! Token revocation and RP-initiated logout.

use super::*;
use neoid_identity::token as identity_token;

impl OidcService {
    /// Revokes an access or refresh token. Unknown tokens are ignored.
    ///
    /// The caller must authenticate as the client that owns the token. A
    /// mismatch is reported as success so the endpoint cannot be used to probe
    /// tokens, following RFC 7009.
    pub async fn revoke(
        &self,
        token: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<(), ServerError> {
        if let Ok(claims) = self.verify_access_token(token, false).await {
            if !self
                .revocation_client_allowed(client_id, client_secret, &claims.aud)
                .await?
            {
                return Ok(());
            }
            if let Ok(jti) = Uuid::parse_str(&claims.jti) {
                sqlx::query(
                    "INSERT INTO access_token_revocations (jti, expires_at, reason)
                     VALUES ($1, to_timestamp($2), 'revoked')
                     ON CONFLICT (jti) DO NOTHING",
                )
                .bind(jti)
                .bind(f64::from(i32::try_from(claims.exp).unwrap_or(i32::MAX)))
                .execute(&self.pool)
                .await?;
                if let Err(error) = self
                    .audit
                    .record_allowed(
                        Uuid::parse_str(&claims.sub).ok(),
                        Uuid::parse_str(&claims.org_id).ok(),
                        "oidc.access_token.revoked",
                        Some(&claims.jti),
                        None,
                    )
                    .await
                {
                    tracing::error!(%error, "cannot audit access token revocation");
                }
            }
            return Ok(());
        }
        let hash = identity_token::hash(token);
        let row = sqlx::query(
            "SELECT f.id, f.client_id, c.client_id AS public_id, f.identity_id,
                    f.organization_id, f.session_id
               FROM refresh_tokens rt
               JOIN refresh_token_families f ON f.id = rt.family_id
               JOIN oauth_clients c ON c.id = f.client_id
              WHERE rt.token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(());
        };
        let public_id: String = row.try_get("public_id")?;
        if !self
            .revocation_client_allowed(client_id, client_secret, &public_id)
            .await?
        {
            return Ok(());
        }
        let family_id: Uuid = row.try_get("id")?;
        sqlx::query(
            "UPDATE refresh_token_families
                SET revoked_at = now(), revoke_reason = 'revoked'
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&self.pool)
        .await?;
        if let Err(error) = self
            .audit
            .record_allowed(
                Some(row.try_get("identity_id")?),
                Some(row.try_get("organization_id")?),
                "oidc.refresh.revoked",
                Some(&family_id.to_string()),
                None,
            )
            .await
        {
            tracing::error!(%error, "cannot audit refresh token revocation");
        }
        Ok(())
    }

    async fn revocation_client_allowed(
        &self,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        token_client_id: &str,
    ) -> Result<bool, ServerError> {
        let client = match client_id {
            Some(id) if !id.is_empty() => self.applications.client(id).await.ok(),
            _ => self.applications.client(token_client_id).await.ok(),
        };
        let Some(client) = client else {
            return Ok(false);
        };
        if client.client_id != token_client_id {
            return Ok(false);
        }
        if client.client_type == ClientType::Confidential {
            let hash = self
                .applications
                .secret_hash(client.id)
                .await
                .map_err(|_| ServerError::InvalidClient)?
                .ok_or(ServerError::InvalidClient)?;
            let secret = client_secret.ok_or(ServerError::InvalidClient)?;
            if !ApplicationService::secret_matches(&hash, secret) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// RP-initiated logout.
    pub async fn logout(
        &self,
        id_token_hint: &str,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, ServerError> {
        let _ = self.refresh_keys(false).await;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.validate_aud = false;
        validation.validate_exp = false;
        let key = self.verification_key(id_token_hint)?;
        let claims =
            jsonwebtoken::decode::<IdTokenClaims>(id_token_hint, &key.decoding, &validation)
                .map_err(|_| ServerError::InvalidGrant)?
                .claims;
        let client = self
            .applications
            .client(&claims.aud)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let sid = Uuid::parse_str(&claims.sid).map_err(|_| ServerError::InvalidGrant)?;
        sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = 'oidc logout'
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(sid)
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "UPDATE refresh_token_families
                SET revoked_at = now(), revoke_reason = 'logout'
              WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(sid)
        .execute(&self.pool)
        .await?;
        if let Err(error) = self
            .audit
            .record_allowed(
                Uuid::parse_str(&claims.sub).ok(),
                Uuid::parse_str(&claims.org_id).ok(),
                "oidc.logout",
                Some(&sid.to_string()),
                None,
            )
            .await
        {
            tracing::error!(%error, "cannot audit logout");
        }
        match post_logout_redirect_uri {
            Some(uri) if client.post_logout_uris.iter().any(|known| known == uri) => {
                Ok(Some(uri.to_owned()))
            }
            Some(_) => Err(ServerError::RedirectUri),
            None => Ok(None),
        }
    }
}
