//! Token exchange, refresh rotation and access token validation.

use super::*;
use neoid_authn::{AdminMfaRequirement, admin_mfa_requirement};
use neoid_identity::token::{self as identity_token, PlainToken};

#[derive(Clone, Copy)]
enum FamilyClaim {
    New(Uuid),
    Rotate { family_id: Uuid, previous_id: Uuid },
}

impl OidcService {
    /// Exchanges a code or refresh token.
    pub async fn exchange(&self, request: &TokenRequest) -> Result<TokenResponse, ServerError> {
        let client = self
            .applications
            .client(&request.client_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if client.client_type == ClientType::Confidential {
            let hash = self
                .applications
                .secret_hash(client.id)
                .await
                .map_err(|_| ServerError::InvalidClient)?
                .ok_or(ServerError::InvalidClient)?;
            let secret = request
                .client_secret
                .as_deref()
                .ok_or(ServerError::InvalidClient)?;
            if !ApplicationService::secret_matches(&hash, secret) {
                return Err(ServerError::InvalidClient);
            }
        }
        match request.grant_type.as_str() {
            "authorization_code" => self.exchange_code(request, &client).await,
            "refresh_token" => self.exchange_refresh(request, &client).await,
            _ => Err(ServerError::InvalidGrant),
        }
    }

    /// UserInfo for a valid access token.
    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfo, ServerError> {
        let claims = self.verify_access_token(access_token, true).await?;
        let identity = self.identity_profile(&claims.sub).await?;
        let scopes = parse_scopes(&claims.scope);
        let wants_profile = scopes.iter().any(|scope| scope == "profile");
        let wants_email = scopes.iter().any(|scope| scope == "email");
        let wants_roles = scopes.iter().any(|scope| scope == "neoid.roles");
        Ok(UserInfo {
            sub: claims.sub,
            name: if wants_profile { identity.0 } else { None },
            email: if wants_email { identity.1 } else { None },
            email_verified: if wants_email { identity.2 } else { None },
            locale: if wants_profile { identity.3 } else { None },
            picture: if wants_profile {
                identity.4.as_deref().map(|token| self.avatar_url(token))
            } else {
                None
            },
            org: claims.org,
            org_id: claims.org_id,
            permissions: claims.permissions,
            roles: wants_roles.then_some(claims.roles),
            groups: wants_roles.then_some(claims.groups),
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn exchange_code(
        &self,
        request: &TokenRequest,
        client: &neoid_applications::OAuthClient,
    ) -> Result<TokenResponse, ServerError> {
        if request.code.is_empty()
            || request.redirect_uri.is_empty()
            || request.code_verifier.is_empty()
        {
            return Err(ServerError::InvalidRequest(
                "code and verifier are required",
            ));
        }
        let hash = identity_token::hash(&request.code);
        let row = sqlx::query(
            "UPDATE authorization_codes
                SET consumed_at = now()
              WHERE code_hash = $1
                AND consumed_at IS NULL
                AND expires_at > now()
              RETURNING identity_id, organization_id, client_id, redirect_uri, scope,
                        nonce, code_challenge, EXTRACT(EPOCH FROM auth_time)::bigint AS auth_time,
                        amr, aal, session_id",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        if row.try_get::<Uuid, _>("client_id")? != client.id
            || row.try_get::<String, _>("redirect_uri")? != request.redirect_uri
        {
            return Err(ServerError::InvalidGrant);
        }
        let challenge: String = row.try_get("code_challenge")?;
        if !(43..=128).contains(&request.code_verifier.len())
            || challenge
                .as_bytes()
                .ct_eq(code_challenge(&request.code_verifier).as_bytes())
                .unwrap_u8()
                != 1
        {
            return Err(ServerError::InvalidGrant);
        }
        let session_id: Option<Uuid> = row.try_get("session_id")?;
        let Some(session_id) = session_id else {
            return Err(ServerError::InvalidGrant);
        };
        let identity_id: Uuid = row.try_get("identity_id")?;
        let session: Option<(i16, Vec<String>, i64)> = sqlx::query_as(
            "SELECT s.aal, s.amr,
                    EXTRACT(EPOCH FROM s.last_authenticated_at)::bigint
               FROM sessions s
               JOIN identities i ON i.id = s.identity_id
              WHERE s.id = $1
                AND s.identity_id = $2
                AND s.revoked_at IS NULL
                AND s.idle_expires_at > now()
                AND s.absolute_expires_at > now()
                AND i.status = 'active'",
        )
        .bind(session_id)
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some((session_aal, session_amr, session_auth_time)) = session else {
            return Err(ServerError::InvalidGrant);
        };
        let pending_family = Uuid::now_v7();
        let organization_id: Uuid = row.try_get("organization_id")?;
        let scopes = parse_scopes(&row.try_get::<String, _>("scope")?);
        // Membership, access policy and client scopes are revalidated when the
        // code is redeemed: they may have changed during the code lifetime.
        let allowed = self
            .applications
            .access_allowed(client.application_id, identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        if !allowed
            || scopes
                .iter()
                .any(|scope| !client.allowed_scopes.contains(scope))
        {
            return Err(ServerError::AccessDenied);
        }
        let result = self
            .issue_tokens(
                client,
                identity_id,
                organization_id,
                &scopes,
                Some(row.try_get::<String, _>("nonce")?),
                session_auth_time,
                session_amr,
                session_aal,
                Some(session_id),
                Some(FamilyClaim::New(pending_family)),
                true,
            )
            .await;
        if matches!(result, Err(ServerError::AccessDenied)) {
            self.revoke_session(session_id, "mfa policy").await?;
        }
        if result.is_err() {
            // The code is already consumed. Do not leave a refresh family that
            // can never be used consistently after a partial issuance failure.
            sqlx::query(
                "UPDATE refresh_token_families
                    SET revoked_at = now(), revoke_reason = 'code exchange failure'
                  WHERE id = $1 AND session_id = $2 AND revoked_at IS NULL",
            )
            .bind(pending_family)
            .bind(session_id)
            .execute(&self.pool)
            .await?;
            return result;
        }
        if result.is_ok() {
            // A revocation may have committed while the code was being
            // exchanged. Do not hand out tokens for a session that is no
            // longer alive; the code is already consumed.
            let alive: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM sessions s
                      JOIN identities i ON i.id = s.identity_id
                     WHERE s.id = $1
                       AND s.revoked_at IS NULL
                       AND s.idle_expires_at > now()
                       AND s.absolute_expires_at > now()
                       AND i.status = 'active'
                 )",
            )
            .bind(session_id)
            .fetch_one(&self.pool)
            .await?;
            if !alive {
                sqlx::query(
                    "UPDATE refresh_token_families
                        SET revoked_at = now(), revoke_reason = 'session revoked'
                      WHERE session_id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .execute(&self.pool)
                .await?;
                return Err(ServerError::InvalidGrant);
            }
        }
        result
    }

    #[allow(clippy::too_many_lines)]
    async fn exchange_refresh(
        &self,
        request: &TokenRequest,
        client: &neoid_applications::OAuthClient,
    ) -> Result<TokenResponse, ServerError> {
        if request.refresh_token.is_empty() {
            return Err(ServerError::InvalidRequest("refresh token is required"));
        }
        let hash = identity_token::hash(&request.refresh_token);
        let row = sqlx::query(
            "SELECT rt.id, rt.family_id, rt.scope,
                    rt.used_at IS NOT NULL AS used,
                    rt.revoked_at IS NOT NULL AS revoked,
                    rt.expires_at <= now() AS expired,
                    f.revoked_at IS NOT NULL AS family_revoked,
                    f.client_id, f.identity_id, f.organization_id, f.session_id,
                    EXTRACT(EPOCH FROM f.auth_time)::bigint AS auth_time,
                    f.amr, f.aal
               FROM refresh_tokens rt
               JOIN refresh_token_families f ON f.id = rt.family_id
              WHERE rt.token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;

        let token_id: Uuid = row.try_get("id")?;
        let family_id: Uuid = row.try_get("family_id")?;
        let session_id: Option<Uuid> = row.try_get("session_id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let organization_id: Uuid = row.try_get("organization_id")?;

        if row.try_get::<bool, _>("used")? {
            if self.refresh_used_recently(token_id).await? {
                // A concurrent retry lost the rotation race; reject it
                // without destroying the session for the winner.
                return Err(ServerError::InvalidGrant);
            }
            self.revoke_refresh_reuse(family_id, session_id, identity_id, organization_id)
                .await?;
            return Err(ServerError::InvalidGrant);
        }
        if row.try_get::<bool, _>("expired")?
            || row.try_get::<bool, _>("revoked")?
            || row.try_get::<bool, _>("family_revoked")?
        {
            return Err(ServerError::InvalidGrant);
        }
        if row.try_get::<Uuid, _>("client_id")? != client.id {
            return Err(ServerError::InvalidGrant);
        }
        let session: Option<(i16, Vec<String>, i64)> = sqlx::query_as(
            "SELECT s.aal, s.amr,
                    EXTRACT(EPOCH FROM s.last_authenticated_at)::bigint
               FROM sessions s
               JOIN identities i ON i.id = s.identity_id
              WHERE s.id = $1
                AND s.identity_id = $2
                AND s.revoked_at IS NULL
                AND s.idle_expires_at > now()
                AND s.absolute_expires_at > now()
                AND i.status = 'active'",
        )
        .bind(session_id)
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some((session_aal, session_amr, session_auth_time)) = session else {
            return Err(ServerError::InvalidGrant);
        };
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if application.organization_id != organization_id
            || !self
                .applications
                .access_allowed(application.id, identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        {
            sqlx::query(
                "UPDATE refresh_token_families
                    SET revoked_at = now(), revoke_reason = 'access revoked'
                  WHERE id = $1 AND revoked_at IS NULL",
            )
            .bind(family_id)
            .execute(&self.pool)
            .await?;
            return Err(ServerError::InvalidGrant);
        }

        // Claim the token atomically: two concurrent refreshes can read the
        // same unused row, but only one conditional UPDATE can win. The loser
        // is treated as reuse and its family is revoked.
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE refresh_tokens
                SET used_at = now()
              WHERE id = $1
                AND used_at IS NULL
                AND revoked_at IS NULL
                AND expires_at > now()
              RETURNING id",
        )
        .bind(token_id)
        .fetch_optional(&self.pool)
        .await?;
        if claimed.is_none() {
            if self.refresh_used_recently(token_id).await? {
                return Err(ServerError::InvalidGrant);
            }
            self.revoke_refresh_reuse(family_id, session_id, identity_id, organization_id)
                .await?;
            return Err(ServerError::InvalidGrant);
        }

        let result = self
            .issue_tokens(
                client,
                identity_id,
                organization_id,
                &parse_scopes(&row.try_get::<String, _>("scope")?),
                None,
                session_auth_time,
                session_amr,
                session_aal,
                session_id,
                Some(FamilyClaim::Rotate {
                    family_id,
                    previous_id: token_id,
                }),
                true,
            )
            .await;
        if result.is_err() {
            // The token is already claimed. Fail closed and invalidate the
            // family instead of leaving a consumed token with a live family.
            self.revoke_family_and_session(family_id, session_id, "refresh failure")
                .await?;
            return result;
        }
        // A revocation may have committed while the tokens were being issued.
        // Re-check before returning them; the refresh token is already claimed,
        // so a revoked session must invalidate the whole family.
        let alive: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM sessions s
                  JOIN identities i ON i.id = s.identity_id
                 WHERE s.id = $1
                   AND s.revoked_at IS NULL
                   AND s.idle_expires_at > now()
                   AND s.absolute_expires_at > now()
                   AND i.status = 'active'
             )",
        )
        .bind(session_id)
        .fetch_one(&self.pool)
        .await?;
        if !alive {
            self.revoke_family_and_session(family_id, session_id, "session revoked")
                .await?;
            return Err(ServerError::InvalidGrant);
        }
        result
    }

    async fn refresh_used_recently(&self, token_id: Uuid) -> Result<bool, ServerError> {
        let recent: bool = sqlx::query_scalar(
            "SELECT used_at IS NOT NULL AND used_at > now() - interval '2 seconds'
               FROM refresh_tokens WHERE id = $1",
        )
        .bind(token_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(recent)
    }

    async fn revoke_refresh_reuse(
        &self,
        family_id: Uuid,
        session_id: Option<Uuid>,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<(), ServerError> {
        sqlx::query("UPDATE refresh_token_families SET revoked_at = now(), revoke_reason = 'reuse' WHERE id = $1")
            .bind(family_id)
            .execute(&self.pool)
            .await?;
        if let Some(session_id) = session_id {
            sqlx::query(
                "UPDATE sessions
                    SET revoked_at = now(), revoke_reason = 'refresh reuse'
                  WHERE id = $1 AND revoked_at IS NULL",
            )
            .bind(session_id)
            .execute(&self.pool)
            .await?;
        }
        if let Err(error) = self
            .audit
            .record_denied(
                Some(identity_id),
                Some(organization_id),
                "oidc.refresh.reused",
                Some(&family_id.to_string()),
                None,
            )
            .await
        {
            tracing::error!(%error, "cannot audit refresh token reuse");
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    async fn issue_tokens(
        &self,
        client: &neoid_applications::OAuthClient,
        identity_id: Uuid,
        organization_id: Uuid,
        scopes: &[String],
        nonce: Option<String>,
        auth_time: i64,
        amr: Vec<String>,
        aal: i16,
        session_id: Option<Uuid>,
        family: Option<FamilyClaim>,
        refresh: bool,
    ) -> Result<TokenResponse, ServerError> {
        let _ = self.refresh_keys(false).await;
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let organization: (String, String, bool) = sqlx::query_as(
            "SELECT slug, name, mfa_required
               FROM organizations WHERE id = $1 AND status = 'active'",
        )
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::AccessDenied)?;
        if organization.2 && aal < 2 {
            // The policy may have changed after the authorization request.
            // Never issue an aal1 token for an organization that now requires
            // a second factor.
            return Err(ServerError::AccessDenied);
        }
        if admin_mfa_requirement(&self.pool, identity_id, aal)
            .await
            .map_err(|_| ServerError::AccessDenied)?
            != AdminMfaRequirement::None
        {
            return Err(ServerError::AccessDenied);
        }
        let profile = self.identity_profile(&identity_id.to_string()).await?;
        let wants_profile = scopes.iter().any(|scope| scope == "profile");
        let wants_email = scopes.iter().any(|scope| scope == "email");
        let wants_roles = scopes.iter().any(|scope| scope == "neoid.roles");
        let (roles, groups) = if wants_roles {
            self.authz
                .role_and_group_context(identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        } else {
            (Vec::new(), Vec::new())
        };
        let wants_permissions = scopes.iter().any(|scope| scope == "neoid.permissions");
        let mut permissions = self
            .applications
            .permissions_for(application.id, identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        // `neoid.permissions` asks for the whole effective set of the
        // application. Without it, a permission is only reported when its own
        // scope was requested, so tokens never carry unused permissions.
        permissions.retain(|permission| {
            client.allowed_scopes.contains(permission)
                && (wants_permissions || scopes.contains(permission))
        });
        let now = unix_now();
        let now_usize = usize::try_from(now).unwrap_or(usize::MAX);
        let access_exp =
            now_usize.saturating_add(usize::try_from(client.access_token_ttl).unwrap_or(0));
        let sid = session_id.map_or_else(|| Uuid::now_v7().to_string(), |id| id.to_string());
        let access = AccessTokenClaims {
            iss: self.issuer.clone(),
            sub: identity_id.to_string(),
            aud: client.client_id.clone(),
            exp: access_exp,
            iat: now_usize,
            jti: Uuid::now_v7().to_string(),
            client_id: client.client_id.clone(),
            scope: scopes.join(" "),
            permissions: permissions.clone(),
            roles: roles.clone(),
            groups: groups.clone(),
            org: organization.0.clone(),
            org_id: organization_id.to_string(),
            amr: amr.clone(),
            aal,
            acr: format!("urn:neoid:aal{aal}"),
            sid: sid.clone(),
            auth_time: usize::try_from(auth_time).unwrap_or(now_usize),
        };
        let id_token = if scopes.iter().any(|scope| scope == "openid") {
            let id = IdTokenClaims {
                iss: self.issuer.clone(),
                sub: identity_id.to_string(),
                aud: client.client_id.clone(),
                exp: access_exp,
                iat: now_usize,
                auth_time: usize::try_from(auth_time).unwrap_or(now_usize),
                nonce,
                amr: amr.clone(),
                aal,
                acr: access.acr.clone(),
                sid,
                name: if wants_profile { profile.0 } else { None },
                email: if wants_email { profile.1 } else { None },
                email_verified: if wants_email { profile.2 } else { None },
                locale: if wants_profile { profile.3 } else { None },
                picture: if wants_profile {
                    profile.4.as_deref().map(|token| self.avatar_url(token))
                } else {
                    None
                },
                roles,
                groups,
                org: organization.0,
                org_id: organization_id.to_string(),
            };
            Some(self.sign(&id, "JWT")?)
        } else {
            None
        };
        let refresh_token = if refresh && scopes.iter().any(|scope| scope == "offline_access") {
            let (family_id, previous_id) = match family {
                Some(FamilyClaim::Rotate {
                    family_id,
                    previous_id,
                }) => (family_id, Some(previous_id)),
                Some(FamilyClaim::New(family_id)) => {
                    sqlx::query(
                        "INSERT INTO refresh_token_families
                            (id, client_id, identity_id, organization_id, session_id,
                             auth_time, amr, aal)
                         VALUES ($1, $2, $3, $4, $5, to_timestamp($6), $7, $8)",
                    )
                    .bind(family_id)
                    .bind(client.id)
                    .bind(identity_id)
                    .bind(organization_id)
                    .bind(session_id)
                    .bind(auth_time)
                    .bind(&amr)
                    .bind(aal)
                    .execute(&self.pool)
                    .await?;
                    (family_id, None)
                }
                None => {
                    let family_id = Uuid::now_v7();
                    sqlx::query(
                        "INSERT INTO refresh_token_families
                            (id, client_id, identity_id, organization_id, session_id,
                             auth_time, amr, aal)
                         VALUES ($1, $2, $3, $4, $5, to_timestamp($6), $7, $8)",
                    )
                    .bind(family_id)
                    .bind(client.id)
                    .bind(identity_id)
                    .bind(organization_id)
                    .bind(session_id)
                    .bind(auth_time)
                    .bind(&amr)
                    .bind(aal)
                    .execute(&self.pool)
                    .await?;
                    (family_id, None)
                }
            };
            let plaintext = PlainToken::generate()?;
            let hash = identity_token::hash(plaintext.expose());
            sqlx::query(
                "INSERT INTO refresh_tokens
                    (id, family_id, token_hash, previous_id, scope, expires_at)
                 VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
            )
            .bind(Uuid::now_v7())
            .bind(family_id)
            .bind(hash.as_slice())
            .bind(previous_id)
            .bind(scopes.join(" "))
            .bind(f64::from(client.refresh_token_ttl))
            .execute(&self.pool)
            .await?;
            Some(plaintext.expose().to_owned())
        } else {
            None
        };
        self.audit
            .record_allowed(
                Some(identity_id),
                Some(organization_id),
                "oidc.tokens.issued",
                Some(&client.client_id),
                None,
            )
            .await?;
        Ok(TokenResponse {
            access_token: self.sign(&access, "at+jwt")?,
            token_type: "Bearer".to_owned(),
            expires_in: i64::from(client.access_token_ttl),
            id_token,
            refresh_token,
            scope: scopes.join(" "),
        })
    }

    async fn revoke_session(&self, session_id: Uuid, reason: &str) -> Result<(), ServerError> {
        sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = $2
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn revoke_family_and_session(
        &self,
        family_id: Uuid,
        session_id: Option<Uuid>,
        reason: &str,
    ) -> Result<(), ServerError> {
        sqlx::query(
            "UPDATE refresh_token_families
                SET revoked_at = now(), revoke_reason = $2
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        if let Some(session_id) = session_id {
            self.revoke_session(session_id, reason).await?;
        }
        Ok(())
    }

    pub(super) async fn verify_access_token(
        &self,
        token: &str,
        check_revocation: bool,
    ) -> Result<AccessTokenClaims, ServerError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.validate_aud = false;
        let key = self.verification_key(token)?;
        let claims = jsonwebtoken::decode::<AccessTokenClaims>(token, &key.decoding, &validation)
            .map_err(|_| ServerError::Token)?
            .claims;
        if check_revocation {
            if let Ok(jti) = Uuid::parse_str(&claims.jti) {
                let revoked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM access_token_revocations WHERE jti = $1)",
                )
                .bind(jti)
                .fetch_one(&self.pool)
                .await?;
                if revoked {
                    return Err(ServerError::Token);
                }
            }
            if let Ok(sub) = Uuid::parse_str(&claims.sub) {
                let requirement = admin_mfa_requirement(&self.pool, sub, claims.aal)
                    .await
                    .map_err(|_| ServerError::Token)?;
                if requirement != AdminMfaRequirement::None {
                    return Err(ServerError::Token);
                }
            }
            if let Ok(sid) = Uuid::parse_str(&claims.sid) {
                let alive: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM sessions
                         WHERE id = $1
                           AND revoked_at IS NULL
                           AND idle_expires_at > now()
                           AND absolute_expires_at > now()
                     )",
                )
                .bind(sid)
                .fetch_one(&self.pool)
                .await?;
                if !alive {
                    return Err(ServerError::Token);
                }
            }
        }
        Ok(claims)
    }
}
