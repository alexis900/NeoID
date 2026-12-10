//! End-to-end OIDC/OAuth tests with multiple applications.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api --test oidc_api -- --ignored`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_applications::{AccessPolicy, ApplicationService, ClientType, NewApplication, NewClient};
use neoid_authz::AuthorizationService;
use neoid_core::MasterKeyRing;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use neoid_oidc::OidcService;
use neoid_oidc::server::AccessTokenClaims;
use neoid_organizations::{NewOrganization, OrganizationPolicy, OrganizationService, Slug};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use url::form_urlencoded::Serializer;
use uuid::Uuid;

const MASTER_KEY: &str = "test-master-key-for-oidc";
const NEW_MASTER_KEY: &str = "test-master-key-for-oidc-rotated";

// The signing keys are a singleton table and these tests rotate or reset them.
// Serialize the binary so they do not race with each other.
static OIDC_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect")
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut serializer = Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

async fn body_of(response: Response<Body>) -> String {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

async fn session(pool: &PgPool, identity_id: Uuid, organization_id: Uuid) -> String {
    session_with_aal(pool, identity_id, organization_id, 1).await
}

async fn session_with_aal(
    pool: &PgPool,
    identity_id: Uuid,
    organization_id: Uuid,
    aal: i16,
) -> String {
    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    let amr: Vec<String> = if aal >= 2 {
        vec!["pwd".to_owned(), "totp".to_owned()]
    } else {
        vec!["pwd".to_owned()]
    };
    sqlx::query(
        "INSERT INTO sessions
            (id, identity_id, organization_id, token_hash, amr, aal,
             idle_expires_at, absolute_expires_at, idle_seconds, absolute_seconds)
         VALUES ($1, $2, $3, $4, $5, $6,
                 now() + interval '1 hour', now() + interval '2 hours', 3600, 7200)",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(organization_id)
    .bind(hash.as_slice())
    .bind(amr)
    .bind(aal)
    .execute(pool)
    .await
    .expect("session");
    format!("neoid_session={token}")
}

async fn confirmed_factor(pool: &PgPool, identity_id: Uuid) {
    sqlx::query(
        "INSERT INTO totp_factors
            (id, identity_id, secret_ciphertext, secret_nonce, confirmed_at)
         VALUES ($1, $2, $3, $4, now())",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(vec![0_u8; 16])
    .bind(vec![0_u8; 12])
    .execute(pool)
    .await
    .expect("factor");
}

struct App {
    client_id: String,
    redirect_uri: String,
    permission: String,
    application_slug: String,
    application_id: Uuid,
}

async fn create_app(
    applications: &ApplicationService,
    authz: &AuthorizationService,
    organization_id: Uuid,
    owner: Uuid,
    membership: Uuid,
    label: &str,
) -> App {
    let slug = format!("{label}{}", Uuid::now_v7().simple());
    let read = format!("{slug}.zone.read");
    let write = format!("{slug}.zone.write");
    let application = applications
        .create(
            organization_id,
            owner,
            NewApplication {
                slug: slug.clone(),
                name: format!("App {label}"),
                description: String::new(),
                access_policy: AccessPolicy::Members,
                permissions: vec![read.clone(), write],
                allowed_groups: Vec::new(),
                allowed_roles: Vec::new(),
            },
            None,
        )
        .await
        .expect("application");
    let role = authz
        .create_role(
            organization_id,
            owner,
            &format!("viewer{label}"),
            "Viewer",
            "",
            std::slice::from_ref(&read),
            None,
        )
        .await
        .expect("role");
    authz
        .assign_role(organization_id, owner, membership, role.id, None)
        .await
        .expect("role assignment");
    let application = applications
        .update(
            organization_id,
            owner,
            application.id,
            &application.name,
            "",
            AccessPolicy::Roles,
            &[],
            &[role.id],
            None,
        )
        .await
        .expect("policy");
    let redirect_uri = format!("https://{slug}.example.test/callback");
    let client = applications
        .create_client(
            organization_id,
            owner,
            NewClient {
                application_id: application.id,
                client_id: format!("{slug}-client"),
                client_type: ClientType::Public,
                redirect_uris: vec![redirect_uri.clone()],
                post_logout_uris: vec![format!("https://{slug}.example.test/")],
                allowed_scopes: vec![
                    "openid".to_owned(),
                    "profile".to_owned(),
                    "email".to_owned(),
                    "offline_access".to_owned(),
                    "neoid.permissions".to_owned(),
                    "neoid.roles".to_owned(),
                    read.clone(),
                ],
                require_pkce: true,
            },
            None,
        )
        .await
        .expect("client");
    App {
        client_id: client.client.client_id,
        redirect_uri,
        permission: read,
        application_slug: slug,
        application_id: application.id,
    }
}

struct AuthorizeCall {
    response: Response<Body>,
    state: String,
    nonce: String,
}

async fn authorize(
    app: &Router,
    cookie: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    organization: &str,
    verifier: &str,
) -> AuthorizeCall {
    let challenge = neoid_oidc::code_challenge(verifier);
    let state = format!("state-{}", Uuid::now_v7());
    let nonce = format!("nonce-{}", Uuid::now_v7());
    let query = form(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", scope),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("neoid_organization", organization),
    ]);
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/oauth2/authorize?{query}"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    AuthorizeCall {
        response,
        state,
        nonce,
    }
}

async fn jwks_key(app: &Router) -> (jsonwebtoken::DecodingKey, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let jwks: Value = serde_json::from_str(&body_of(response).await).expect("jwks");
    let key = &jwks["keys"][0];
    let decoding = jsonwebtoken::DecodingKey::from_rsa_components(
        key["n"].as_str().expect("n"),
        key["e"].as_str().expect("e"),
    )
    .expect("rsa key");
    (decoding, jwks)
}

fn decode_claims<T: serde::de::DeserializeOwned>(
    token: &str,
    key: &jsonwebtoken::DecodingKey,
) -> T {
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&["https://id.example.test"]);
    validation.validate_aud = false;
    jsonwebtoken::decode::<T>(token, key, &validation)
        .expect("valid token")
        .claims
}

async fn complete_consent(
    app: &Router,
    cookie: &str,
    authorize_response: &Response<Body>,
) -> String {
    let location = authorize_response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    if location.contains("code=") {
        return location.to_owned();
    }
    let base = url::Url::parse("https://id.example.test").expect("base");
    let url = base.join(location).expect("consent url");
    let request_id = url
        .query_pairs()
        .find(|(key, _)| key == "consent")
        .map(|(_, value)| value.into_owned())
        .expect("consent id");
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/oauth/consent/{request_id}"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let info: Value = serde_json::from_str(&body_of(response).await).expect("info");
    assert!(info["client_name"].as_str().is_some());

    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/oauth/consent/{request_id}"))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"allow":true}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let decision: Value = serde_json::from_str(&body_of(response).await).expect("decision");
    decision["redirect"].as_str().expect("redirect").to_owned()
}

async fn exchange(
    app: &Router,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Response<Body> {
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ]);
    app.clone()
        .oneshot(
            Request::post("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn oidc_flow_supports_multiple_applications() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    // Signing keys are encrypted with a test master key. Remove any key left
    // by another run so the shared CI database can start the server later.
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let applications = ApplicationService::new(pool.clone());
    let authz = AuthorizationService::new(pool.clone());

    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7().simple())).expect("slug"),
            name: "Homelab".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization");
    let email =
        EmailAddress::parse(&format!("oidc-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("activate");
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(organization.id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         SELECT $1, $2, id FROM roles WHERE organization_id = $1 AND key = 'owner'",
    )
    .bind(organization.id)
    .bind(membership_id)
    .execute(&pool)
    .await
    .expect("owner role");

    let first = create_app(
        &applications,
        &authz,
        organization.id,
        identity_id,
        membership_id,
        "alpha",
    )
    .await;
    let second = create_app(
        &applications,
        &authz,
        organization.id,
        identity_id,
        membership_id,
        "beta",
    )
    .await;

    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let oidc = state.oidc().expect("oidc").clone();
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization.id).await;

    let discovery = app
        .clone()
        .oneshot(
            Request::get("/.well-known/openid-configuration")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(discovery.status(), StatusCode::OK);
    let discovery: Value = serde_json::from_str(&body_of(discovery).await).expect("discovery");
    assert_eq!(discovery["issuer"], "https://id.example.test");

    let applications_response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/organizations/{}/applications",
                organization.id
            ))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    let applications_status = applications_response.status();
    let applications_body = body_of(applications_response).await;
    assert_eq!(applications_status, StatusCode::OK, "{applications_body}");
    let applications_json: Value = serde_json::from_str(&applications_body).expect("applications");
    assert_eq!(
        applications_json
            .as_array()
            .expect("applications array")
            .len(),
        2
    );
    let clients_response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/organizations/{}/applications/{}/clients",
                organization.id, first.application_id
            ))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    let clients_status = clients_response.status();
    let clients_body = body_of(clients_response).await;
    assert_eq!(clients_status, StatusCode::OK, "{clients_body}");

    let (jwks, jwks_value) = jwks_key(&app).await;
    let verifier = neoid_oidc::verifier();
    let scope = format!(
        "openid profile email offline_access neoid.permissions neoid.roles {}",
        first.permission
    );
    let call = authorize(
        &app,
        &cookie,
        &first.client_id,
        &first.redirect_uri,
        &scope,
        organization.slug.as_str(),
        &verifier,
    )
    .await;
    assert_eq!(call.response.status(), StatusCode::SEE_OTHER);
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let redirect_url = url::Url::parse(&redirect).expect("redirect");
    assert_eq!(
        redirect_url
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned()),
        Some(call.state.clone())
    );
    let code = redirect_url
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("code");
    let token_response = exchange(
        &app,
        &first.client_id,
        &code,
        &first.redirect_uri,
        &verifier,
    )
    .await;
    assert_eq!(token_response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(token_response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access");
    let claims = decode_claims::<AccessTokenClaims>(access, &jwks);
    assert_eq!(claims.aud, first.client_id);
    assert_eq!(claims.permissions, vec![first.permission.clone()]);
    assert_eq!(claims.org, organization.slug.as_str());
    assert!(claims.roles.contains(&"owner".to_owned()));
    assert!(claims.groups.is_empty());
    let id_token = tokens["id_token"].as_str().expect("id token");
    let id_claims = decode_claims::<IdClaims>(id_token, &jwks);
    assert_eq!(id_claims.iss, "https://id.example.test");
    assert_eq!(id_claims.aud, first.client_id);
    assert_eq!(id_claims.nonce.as_deref(), Some(call.nonce.as_str()));
    assert_eq!(id_claims.sub, identity_id.to_string());
    assert!(tokens["refresh_token"].as_str().is_some());

    // The `openidconnect` crate consumes the discovery document and verifies
    // the ID token signature, audience, issuer and nonce.
    let metadata: openidconnect::core::CoreProviderMetadata =
        serde_json::from_value(discovery).expect("openidconnect metadata");
    assert_eq!(metadata.issuer().as_str(), "https://id.example.test");
    assert_eq!(
        metadata.authorization_endpoint().as_str(),
        "https://id.example.test/oauth2/authorize"
    );
    let signature_keys: openidconnect::core::CoreJsonWebKeySet =
        serde_json::from_value(jwks_value).expect("openidconnect jwks");
    let id_verifier = openidconnect::IdTokenVerifier::new_public_client(
        openidconnect::ClientId::new(first.client_id.clone()),
        openidconnect::IssuerUrl::new("https://id.example.test".to_owned()).expect("issuer"),
        signature_keys,
    );
    let id_token: openidconnect::core::CoreIdToken = id_token.parse().expect("id token");
    let nonce = openidconnect::Nonce::new(call.nonce.clone());
    let openid_claims = id_token
        .claims(&id_verifier, &nonce)
        .expect("openidconnect validates the ID token");
    assert_eq!(openid_claims.subject().as_str(), identity_id.to_string());

    // A profile image is exposed to clients as the standard `picture` claim.
    let avatar_token = neoid_identity::AvatarStore::new_token().expect("avatar token");
    sqlx::query("UPDATE identities SET avatar_token = $2 WHERE id = $1")
        .bind(identity_id)
        .bind(&avatar_token)
        .execute(&pool)
        .await
        .expect("avatar");

    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::OK);
    let userinfo: Value = serde_json::from_str(&body_of(userinfo).await).expect("userinfo");
    assert_eq!(userinfo["sub"], identity_id.to_string());
    assert_eq!(userinfo["org"], organization.slug.as_str());
    assert_eq!(userinfo["roles"][0], "owner");
    assert_eq!(
        userinfo["picture"],
        format!("https://id.example.test/avatars/{avatar_token}")
    );

    // Rotating the signing keys keeps old tokens verifiable and publishes the
    // new keys; subsequent tokens use the new current key.
    let old_kid = jsonwebtoken::decode_header(access)
        .expect("header")
        .kid
        .expect("kid");
    oidc.rotate_keys().await.expect("rotate keys");
    let jwks_response = app
        .clone()
        .oneshot(
            Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let jwks_json: Value = serde_json::from_str(&body_of(jwks_response).await).expect("jwks");
    assert!(jwks_json["keys"].as_array().expect("keys").len() >= 3);
    let (jwks, _) = jwks_key(&app).await;
    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::OK);

    // Reusing a code fails.
    let replay = exchange(
        &app,
        &first.client_id,
        &code,
        &first.redirect_uri,
        &verifier,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    // A wrong verifier cannot redeem a fresh code.
    let wrong_verifier = neoid_oidc::verifier();
    let call = authorize(
        &app,
        &cookie,
        &first.client_id,
        &first.redirect_uri,
        &format!("openid {}", first.permission),
        organization.slug.as_str(),
        &wrong_verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let denied = exchange(
        &app,
        &first.client_id,
        &code,
        &first.redirect_uri,
        &neoid_oidc::verifier(),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);

    // A redirect URI that differs from the one used in the request fails.
    let verifier = neoid_oidc::verifier();
    let call = authorize(
        &app,
        &cookie,
        &first.client_id,
        &first.redirect_uri,
        &format!("openid {}", first.permission),
        organization.slug.as_str(),
        &verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let denied = exchange(
        &app,
        &first.client_id,
        &code,
        "https://attacker.example.test/callback",
        &verifier,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);

    // Refresh rotation and reuse detection: reuse revokes the family and the
    // session, so previously issued access tokens stop working too.
    let refresh = tokens["refresh_token"].as_str().expect("refresh");
    let rotated = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &first.client_id),
        ],
    )
    .await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated: Value = serde_json::from_str(&body_of(rotated).await).expect("rotated");
    let rotated_access = rotated["access_token"].as_str().expect("rotated access");
    assert_ne!(
        jsonwebtoken::decode_header(rotated_access)
            .expect("header")
            .kid
            .expect("kid"),
        old_kid
    );
    let new_refresh = rotated["refresh_token"].as_str().expect("new refresh");
    tokio::time::sleep(tokio::time::Duration::from_secs(6)).await;
    let rewarded = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &first.client_id),
        ],
    )
    .await;
    assert_eq!(rewarded.status(), StatusCode::BAD_REQUEST);
    let revoked_family = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", new_refresh),
            ("client_id", &first.client_id),
        ],
    )
    .await;
    assert_eq!(revoked_family.status(), StatusCode::BAD_REQUEST);
    let stale_access = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(stale_access.status(), StatusCode::UNAUTHORIZED);

    // A second application gets its own audience and permissions, without
    // leaking the permissions of the first one.
    let cookie = session(&pool, identity_id, organization.id).await;
    let verifier = neoid_oidc::verifier();
    let second_scope = format!(
        "openid offline_access neoid.permissions {}",
        second.permission
    );
    let call = authorize(
        &app,
        &cookie,
        &second.client_id,
        &second.redirect_uri,
        &second_scope,
        organization.slug.as_str(),
        &verifier,
    )
    .await;
    assert_eq!(call.response.status(), StatusCode::SEE_OTHER);
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let token_response = exchange(
        &app,
        &second.client_id,
        &code,
        &second.redirect_uri,
        &verifier,
    )
    .await;
    assert_eq!(token_response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(token_response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access");
    let claims = decode_claims::<AccessTokenClaims>(access, &jwks);
    assert_eq!(claims.aud, second.client_id);
    assert_eq!(claims.permissions, vec![second.permission.clone()]);
    let id_token = tokens["id_token"].as_str().expect("id token");
    let refresh = tokens["refresh_token"].as_str().expect("refresh");

    // Revocation is bound to the owning client.
    let revoke = post_form(&app, "/oauth2/revoke", &[("token", access)]).await;
    assert_eq!(revoke.status(), StatusCode::OK);
    let wrong_client = post_form(
        &app,
        "/oauth2/revoke",
        &[("token", access), ("client_id", &first.client_id)],
    )
    .await;
    assert_eq!(wrong_client.status(), StatusCode::OK);
    let owned = post_form(
        &app,
        "/oauth2/revoke",
        &[("token", access), ("client_id", &second.client_id)],
    )
    .await;
    assert_eq!(owned.status(), StatusCode::OK);
    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);

    // Logout terminates the session, revokes the refresh family and redirects
    // only to a registered post-logout URI.
    let logout = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/oauth2/logout?id_token_hint={id_token}&post_logout_redirect_uri=https%3A%2F%2F{}.example.test%2F",
                second.application_slug
            ))
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    let refresh_after_logout = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &second.client_id),
        ],
    )
    .await;
    assert_eq!(refresh_after_logout.status(), StatusCode::BAD_REQUEST);

    // A scope the client is not allowed to request is rejected before consent.
    let cookie = session(&pool, identity_id, organization.id).await;
    let verifier = neoid_oidc::verifier();
    let denied_scope = format!("openid {}", first.permission);
    let denied = authorize(
        &app,
        &cookie,
        &second.client_id,
        &second.redirect_uri,
        &denied_scope,
        organization.slug.as_str(),
        &verifier,
    )
    .await;
    assert_eq!(denied.response.status(), StatusCode::SEE_OTHER);
    let location = denied
        .response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    assert!(location.contains("error=invalid_scope"), "{location}");

    // An unregistered redirect URI is never used for error redirects.
    let unregistered = authorize(
        &app,
        &cookie,
        &second.client_id,
        "https://attacker.example.test/callback",
        "openid",
        organization.slug.as_str(),
        &neoid_oidc::verifier(),
    )
    .await;
    assert_eq!(unregistered.response.status(), StatusCode::BAD_REQUEST);

    // An identity from another organization cannot authorize the application.
    let other_organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("other-{}", Uuid::now_v7().simple())).expect("slug"),
            name: "Other".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("other organization");
    let other_email =
        EmailAddress::parse(&format!("other-{}@example.com", Uuid::now_v7())).expect("email");
    let other_identity = identities
        .register(Registration::new(other_email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(other_identity)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(other_identity)
        .execute(&pool)
        .await
        .expect("activate");
    let other_membership = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(other_membership)
    .bind(other_organization.id)
    .bind(other_identity)
    .execute(&pool)
    .await
    .expect("membership");
    let other_cookie = session(&pool, other_identity, other_organization.id).await;
    let cross = authorize(
        &app,
        &other_cookie,
        &second.client_id,
        &second.redirect_uri,
        "openid",
        organization.slug.as_str(),
        &neoid_oidc::verifier(),
    )
    .await;
    assert_eq!(cross.response.status(), StatusCode::SEE_OTHER);
    let location = cross
        .response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    assert!(location.contains("error=access_denied"), "{location}");

    // The master key can be rotated without losing the stored keys.
    let rotation = MasterKeyRing::new(2, NEW_MASTER_KEY.into(), Some((1, MASTER_KEY.into())));
    neoid_oidc::reencrypt_signing_keys(pool.clone(), rotation.clone(), Some(2))
        .await
        .expect("reencrypt");
    let reloaded = OidcService::new(
        pool.clone(),
        "https://id.example.test",
        MasterKeyRing::single(2, NEW_MASTER_KEY),
        ApplicationService::new(pool.clone()),
        AuthorizationService::new(pool.clone()),
    )
    .await
    .expect("load with the new master key");
    assert!(
        !reloaded.jwks().await["keys"]
            .as_array()
            .expect("keys")
            .is_empty()
    );
    assert!(
        neoid_oidc::verify_signing_keys(pool.clone(), rotation.clone())
            .await
            .expect("verify v2")
            > 0
    );
    neoid_oidc::reencrypt_signing_keys(pool.clone(), rotation, Some(1))
        .await
        .expect("restore master key");
    assert!(
        neoid_oidc::verify_signing_keys(pool.clone(), MasterKeyRing::single(1, MASTER_KEY),)
            .await
            .expect("verify v1")
            > 0
    );

    let audit_actions: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT action FROM audit_events WHERE organization_id = $1")
            .bind(organization.id)
            .fetch_all(&pool)
            .await
            .expect("audit events");
    for expected in [
        "application.created",
        "application.updated",
        "oauth.client.created",
        "role.created",
        "role.assigned",
        "oidc.consent.granted",
        "oidc.code.issued",
        "oidc.tokens.issued",
        "oidc.refresh.reused",
        "oidc.access_token.revoked",
        "oidc.logout",
    ] {
        assert!(
            audit_actions.iter().any(|action| action == expected),
            "missing audit event {expected}: {audit_actions:?}"
        );
    }

    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
}

async fn claim_permissions(
    app: &Router,
    cookie: &str,
    app_config: &App,
    organization: &str,
    scope: &str,
    jwks: &jsonwebtoken::DecodingKey,
) -> Vec<String> {
    let verifier = neoid_oidc::verifier();
    let call = authorize(
        app,
        cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        scope,
        organization,
        &verifier,
    )
    .await;
    assert_eq!(call.response.status(), StatusCode::SEE_OTHER);
    let redirect = complete_consent(app, cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        &verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access");
    decode_claims::<AccessTokenClaims>(access, jwks).permissions
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn permissions_claim_follows_the_neoid_permissions_scope() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    // The role also grants a permission the client cannot request, to prove the
    // claim stays inside `client_allowed_scopes` even with `neoid.permissions`.
    let write = format!("{}.zone.write", app_config.application_slug);
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_key)
         SELECT id, $3 FROM roles
          WHERE organization_id = $1 AND key = $2
         ON CONFLICT DO NOTHING",
    )
    .bind(organization_id)
    .bind("viewerpolicy")
    .bind(&write)
    .execute(&pool)
    .await
    .expect("grant write");

    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let (jwks, _) = jwks_key(&app).await;

    // `neoid.permissions` activates the claim with the effective set; the
    // permission that the client cannot request is filtered out.
    assert_eq!(
        claim_permissions(
            &app,
            &cookie,
            &app_config,
            &slug,
            "openid neoid.permissions",
            &jwks,
        )
        .await,
        vec![app_config.permission.clone()]
    );
    // Without `neoid.permissions`, only explicitly requested scopes appear.
    assert_eq!(
        claim_permissions(
            &app,
            &cookie,
            &app_config,
            &slug,
            &format!("openid {}", app_config.permission),
            &jwks,
        )
        .await,
        vec![app_config.permission.clone()]
    );
    assert!(
        claim_permissions(&app, &cookie, &app_config, &slug, "openid", &jwks)
            .await
            .is_empty()
    );
}

fn code_of(redirect: &str) -> String {
    url::Url::parse(redirect)
        .expect("redirect")
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("code")
}

async fn post_form(app: &Router, path: &str, pairs: &[(&str, &str)]) -> Response<Body> {
    app.clone()
        .oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form(pairs)))
                .expect("request"),
        )
        .await
        .expect("response")
}

#[derive(Debug, serde::Deserialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: String,
    nonce: Option<String>,
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn authorize_denies_a_password_only_session_for_an_mfa_organization() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let applications = ApplicationService::new(pool.clone());
    let authz = AuthorizationService::new(pool.clone());

    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("mfa-org-{}", Uuid::now_v7().simple())).expect("slug"),
            name: "Protected".to_owned(),
            policy: OrganizationPolicy {
                mfa_required: true,
                ..OrganizationPolicy::default()
            },
        })
        .await
        .expect("organization");
    let email =
        EmailAddress::parse(&format!("oidc-mfa-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("activate");
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(organization.id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         SELECT $1, $2, id FROM roles WHERE organization_id = $1 AND key = 'owner'",
    )
    .bind(organization.id)
    .bind(membership_id)
    .execute(&pool)
    .await
    .expect("owner role");

    let app_config = create_app(
        &applications,
        &authz,
        organization.id,
        identity_id,
        membership_id,
        "mfa",
    )
    .await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization.id).await;

    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        "openid profile",
        &organization.slug.to_string(),
        "verifier-123456789012345678901234567890123456789012345678901234567890",
    )
    .await;
    assert_eq!(call.response.status(), StatusCode::FORBIDDEN);
    let _ = (&call.state, &call.nonce, app_config.permission);
}

async fn session_without_organization(pool: &PgPool, identity_id: Uuid) -> String {
    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO sessions
            (id, identity_id, organization_id, token_hash, amr, aal,
             idle_expires_at, absolute_expires_at, idle_seconds, absolute_seconds)
         VALUES ($1, $2, NULL, $3, ARRAY['pwd'], 1,
                 now() + interval '1 hour', now() + interval '2 hours', 3600, 7200)",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(hash.as_slice())
    .execute(pool)
    .await
    .expect("session");
    format!("neoid_session={token}")
}

async fn authorize_without_organization(
    app: &Router,
    cookie: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    verifier: &str,
) -> Response<Body> {
    let challenge = neoid_oidc::code_challenge(verifier);
    let query = form(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", scope),
        ("state", "state-null-org"),
        ("nonce", "nonce-null-org"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    app.clone()
        .oneshot(
            Request::get(format!("/oauth2/authorize?{query}"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn consent_decision(
    app: &Router,
    cookie: &str,
    location: &str,
    allow: bool,
) -> Response<Body> {
    let base = url::Url::parse("https://id.example.test").expect("base");
    let url = base.join(location).expect("consent url");
    let request_id = url
        .query_pairs()
        .find(|(key, _)| key == "consent")
        .map(|(_, value)| value.into_owned())
        .expect("consent id");
    app.clone()
        .oneshot(
            Request::post(format!("/v1/oauth/consent/{request_id}"))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"allow":{allow}}}"#)))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn oidc_fixture(pool: &PgPool, mfa_required: bool) -> (String, Uuid, Uuid, App) {
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let applications = ApplicationService::new(pool.clone());
    let authz = AuthorizationService::new(pool.clone());
    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7().simple())).expect("slug"),
            name: "Policy".to_owned(),
            policy: OrganizationPolicy {
                mfa_required,
                ..OrganizationPolicy::default()
            },
        })
        .await
        .expect("organization");
    let email =
        EmailAddress::parse(&format!("oidc-policy-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(pool)
        .await
        .expect("activate");
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(organization.id)
    .bind(identity_id)
    .execute(pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         SELECT $1, $2, id FROM roles WHERE organization_id = $1 AND key = 'owner'",
    )
    .bind(organization.id)
    .bind(membership_id)
    .execute(pool)
    .await
    .expect("owner role");
    let app_config = create_app(
        &applications,
        &authz,
        organization.id,
        identity_id,
        membership_id,
        "policy",
    )
    .await;
    (
        organization.slug.to_string(),
        organization.id,
        identity_id,
        app_config,
    )
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn authorize_without_organization_denies_a_null_org_session() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, _, identity_id, app_config) = oidc_fixture(&pool, true).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    // The session has no active organization; the only membership is the MFA
    // tenant, which is what the flow would select.
    let cookie = session_without_organization(&pool, identity_id).await;
    let response = authorize_without_organization(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        "openid profile",
        "verifier-123456789012345678901234567890123456789012345678901234567890",
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let _ = slug;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_consent_allows_only_one_code() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let location = call
        .response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location")
        .to_owned();
    let base = url::Url::parse("https://id.example.test").expect("base");
    let url = base.join(&location).expect("consent url");
    let request_id: Uuid = url
        .query_pairs()
        .find(|(key, _)| key == "consent")
        .map(|(_, value)| value.into_owned())
        .expect("consent id")
        .parse()
        .expect("uuid");

    let (allow, deny) = tokio::join!(
        consent_decision(&app, &cookie, &location, true),
        consent_decision(&app, &cookie, &location, false),
    );
    let statuses = [allow.status(), deny.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::NOT_FOUND)
            .count(),
        1,
        "{statuses:?}"
    );
    let codes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM authorization_codes WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .expect("codes");
    assert_eq!(codes, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn consent_rechecks_the_mfa_policy() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session_without_organization(&pool, identity_id).await;
    let response = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        "openid profile",
        &slug,
        "verifier-123456789012345678901234567890123456789012345678901234567890",
    )
    .await
    .response;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location")
        .to_owned();
    sqlx::query("UPDATE organizations SET mfa_required = true WHERE id = $1")
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("policy");
    let denied = consent_decision(&app, &cookie, &location, true).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn token_exchange_rechecks_the_mfa_policy() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session_without_organization(&pool, identity_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let response = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        "openid profile",
        &slug,
        verifier,
    )
    .await
    .response;
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location")
        .to_owned();
    let decision = consent_decision(&app, &cookie, &location, true).await;
    assert_eq!(decision.status(), StatusCode::OK);
    let redirect: Value = serde_json::from_str(&body_of(decision).await).expect("decision");
    let redirect = redirect["redirect"].as_str().expect("redirect");
    let code = url::Url::parse(redirect)
        .expect("url")
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("code");

    sqlx::query("UPDATE organizations SET mfa_required = true WHERE id = $1")
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("policy");
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = serde_json::from_str(&body_of(response).await).expect("error");
    assert_eq!(body["error"], "access_denied");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn admin_without_factor_cannot_authorize_oidc() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("platform admin");
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        "openid profile",
        &slug,
        "verifier-123456789012345678901234567890123456789012345678901234567890",
    )
    .await;
    assert_eq!(call.response.status(), StatusCode::FORBIDDEN);
    let location = call
        .response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(!location.contains("code="));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn admin_promotion_invalidates_existing_refresh_and_access_tokens() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let refresh = tokens["refresh_token"].as_str().expect("refresh");
    let access = tokens["access_token"].as_str().expect("access");

    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("platform admin");

    let denied = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &app_config.client_id),
        ],
    )
    .await;
    assert!(!denied.status().is_success());
    let family_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM refresh_token_families
          WHERE identity_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("family");
    assert!(family_revoked, "the family must be revoked");

    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn admin_with_factor_completes_authorize_and_refresh() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("platform admin");
    confirmed_factor(&pool, identity_id).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session_with_aal(&pool, identity_id, organization_id, 2).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access");
    let refresh = tokens["refresh_token"].as_str().expect("refresh");
    let (key, _) = jwks_key(&app).await;
    let claims: AccessTokenClaims = decode_claims(access, &key);
    assert_eq!(claims.aal, 2);
    assert!(claims.amr.iter().any(|method| method == "totp"));

    let rotated = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &app_config.client_id),
        ],
    )
    .await;
    assert_eq!(rotated.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_refresh_allows_one_rotation_and_revokes_reuse() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();

    let pairs = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
        ("client_id", app_config.client_id.as_str()),
    ];
    let (first, second) = tokio::join!(
        post_form(&app, "/oauth2/token", &pairs),
        post_form(&app, "/oauth2/token", &pairs),
    );
    let statuses = [first.status(), second.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "only one concurrent refresh may rotate the token: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::BAD_REQUEST)
            .count(),
        1,
        "the losing refresh must be rejected: {statuses:?}"
    );

    let winner = if first.status() == StatusCode::OK {
        first
    } else {
        second
    };
    let winner: Value = serde_json::from_str(&body_of(winner).await).expect("winner");
    let new_refresh = winner["refresh_token"].as_str().expect("new refresh");
    let after_reuse = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", new_refresh),
            ("client_id", &app_config.client_id),
        ],
    )
    .await;
    assert_eq!(
        after_reuse.status(),
        StatusCode::OK,
        "a concurrent loser must not revoke the winner's new token"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn token_issuance_fails_closed_when_the_audit_fails() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);

    let internal_client: Uuid =
        sqlx::query_scalar("SELECT id FROM oauth_clients WHERE client_id = $1")
            .bind(&app_config.client_id)
            .fetch_one(&pool)
            .await
            .expect("internal client");
    let other_family = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO refresh_token_families
            (id, client_id, identity_id, organization_id, session_id, auth_time, amr, aal)
         SELECT $1, $2, $3, $4, id, now(), ARRAY['pwd'], 1
           FROM sessions WHERE identity_id = $3 LIMIT 1",
    )
    .bind(other_family)
    .bind(internal_client)
    .bind(identity_id)
    .bind(organization_id)
    .execute(&pool)
    .await
    .expect("other family");

    sqlx::query("DROP TRIGGER IF EXISTS reject_token_audit_trigger ON audit_events")
        .execute(&pool)
        .await
        .expect("drop stale trigger");
    sqlx::query(
        "CREATE OR REPLACE FUNCTION reject_token_audit() RETURNS trigger AS $$
         BEGIN
             IF NEW.action = 'oidc.tokens.issued' THEN
                 RAISE EXCEPTION 'audit unavailable';
             END IF;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .expect("function");
    sqlx::query(
        "CREATE TRIGGER reject_token_audit_trigger
         BEFORE INSERT ON audit_events
         FOR EACH ROW EXECUTE FUNCTION reject_token_audit()",
    )
    .execute(&pool)
    .await
    .expect("trigger");

    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    let status = response.status();

    sqlx::query("DROP TRIGGER reject_token_audit_trigger ON audit_events")
        .execute(&pool)
        .await
        .expect("drop trigger");
    sqlx::query("DROP FUNCTION reject_token_audit()")
        .execute(&pool)
        .await
        .expect("drop function");

    let pending_revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM refresh_token_families
             WHERE identity_id = $1 AND revoke_reason = 'code exchange failure'
         )",
    )
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("pending family state");
    let untouched: bool =
        sqlx::query_scalar("SELECT revoked_at IS NULL FROM refresh_token_families WHERE id = $1")
            .bind(other_family)
            .fetch_one(&pool)
            .await
            .expect("other family state");

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        pending_revoked,
        "the exchange family must be revoked on audit failure"
    );
    assert!(
        untouched,
        "a failed exchange must not revoke other families"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn authorization_code_uses_session_auth_time() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    let auth_time: i64 = sqlx::query_scalar(
        "INSERT INTO sessions
            (id, identity_id, organization_id, token_hash, amr, aal,
             created_at, step_up_at, last_authenticated_at,
             idle_expires_at, absolute_expires_at, idle_seconds, absolute_seconds)
         VALUES ($1, $2, $3, $4, ARRAY['pwd', 'totp'], 2,
                 now() - interval '10 minutes', NULL, now() - interval '2 minutes',
                 now() + interval '1 hour', now() + interval '2 hours', 3600, 7200)
         RETURNING EXTRACT(EPOCH FROM last_authenticated_at)::bigint",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(organization_id)
    .bind(hash.as_slice())
    .fetch_one(&pool)
    .await
    .expect("aged session");
    let cookie = format!("neoid_session={token}");
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access");
    let (key, _) = jwks_key(&app).await;
    let claims: AccessTokenClaims = decode_claims(access, &key);
    let expected = usize::try_from(auth_time).expect("auth_time");
    assert!(
        claims.auth_time >= expected && claims.auth_time <= expected + 5,
        "auth_time {} should match the session authentication time {}",
        claims.auth_time,
        expected
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reserved_application_namespaces_are_rejected() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    let (_, organization_id, identity_id, _) = oidc_fixture(&pool, false).await;
    let applications = ApplicationService::new(pool.clone());
    for slug in ["platform", "org", "neoid", "openid"] {
        let error = applications
            .create(
                organization_id,
                identity_id,
                NewApplication {
                    slug: slug.to_owned(),
                    name: "Reserved".to_owned(),
                    description: String::new(),
                    access_policy: AccessPolicy::Open,
                    permissions: vec![format!("{slug}.admin")],
                    allowed_groups: Vec::new(),
                    allowed_roles: Vec::new(),
                },
                None,
            )
            .await
            .expect_err("reserved slug");
        assert!(
            matches!(error, neoid_applications::ApplicationError::Validation(_)),
            "{slug}: {error}"
        );
    }

    let slug = format!("collision{}", Uuid::now_v7().simple());
    let key = format!("{slug}.read");
    sqlx::query(
        "INSERT INTO permissions (key, description, category) VALUES ($1, 'x', 'platform')",
    )
    .bind(&key)
    .execute(&pool)
    .await
    .expect("preexisting permission");
    let error = applications
        .create(
            organization_id,
            identity_id,
            NewApplication {
                slug,
                name: "Collision".to_owned(),
                description: String::new(),
                access_policy: AccessPolicy::Open,
                permissions: vec![key.clone()],
                allowed_groups: Vec::new(),
                allowed_roles: Vec::new(),
            },
            None,
        )
        .await
        .expect_err("preexisting key");
    assert!(
        matches!(error, neoid_applications::ApplicationError::Validation(_)),
        "{error}"
    );
    sqlx::query("DELETE FROM permissions WHERE key = $1")
        .bind(&key)
        .execute(&pool)
        .await
        .expect("cleanup permission");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn idle_sessions_cannot_refresh_or_use_userinfo() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let access = tokens["access_token"].as_str().expect("access").to_owned();
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();

    sqlx::query(
        "UPDATE sessions SET idle_expires_at = now() - interval '1 minute' WHERE identity_id = $1",
    )
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("expire idle");

    let refreshed = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &app_config.client_id),
        ],
    )
    .await;
    assert_eq!(refreshed.status(), StatusCode::BAD_REQUEST);

    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn prompt_and_max_age_force_a_fresh_login() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, organization_id).await;
    sqlx::query(
        "UPDATE sessions SET created_at = now() - interval '1 hour',
                             last_authenticated_at = now() - interval '1 hour'
          WHERE identity_id = $1",
    )
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("age session");
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let query = form(&[
        ("client_id", app_config.client_id.as_str()),
        ("redirect_uri", app_config.redirect_uri.as_str()),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "state-148"),
        ("nonce", "nonce-148"),
        (
            "code_challenge",
            neoid_oidc::code_challenge(verifier).as_str(),
        ),
        ("code_challenge_method", "S256"),
        ("neoid_organization", slug.as_str()),
        ("max_age", "1"),
    ]);
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/oauth2/authorize?{query}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    assert!(location.contains("login_required"), "{location}");

    let prompt_none = format!("{query}&prompt=none");
    let response = app
        .oneshot(
            Request::get(format!("/oauth2/authorize?{prompt_none}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    assert!(location.starts_with(&app_config.redirect_uri), "{location}");
    assert!(location.contains("error=login_required"), "{location}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn admin_mfa_reset_invalidates_oidc_tokens() {
    let _guard = OIDC_TEST_LOCK.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("clean signing keys");
    let (slug, organization_id, identity_id, app_config) = oidc_fixture(&pool, false).await;
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("platform admin");
    confirmed_factor(&pool, identity_id).await;
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_csrf(false)
        .with_oidc_configured(
            "https://id.example.test",
            MasterKeyRing::single(1, MASTER_KEY),
        )
        .await
        .expect("oidc");
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session_with_aal(&pool, identity_id, organization_id, 2).await;
    let verifier = "verifier-123456789012345678901234567890123456789012345678901234567890";
    let call = authorize(
        &app,
        &cookie,
        &app_config.client_id,
        &app_config.redirect_uri,
        &format!("openid offline_access {}", app_config.permission),
        &slug,
        verifier,
    )
    .await;
    let redirect = complete_consent(&app, &cookie, &call.response).await;
    let code = code_of(&redirect);
    let response = exchange(
        &app,
        &app_config.client_id,
        &code,
        &app_config.redirect_uri,
        verifier,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = serde_json::from_str(&body_of(response).await).expect("tokens");
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    let access = tokens["access_token"].as_str().expect("access").to_owned();

    let context = neoid_authn::OperatorContext {
        host: "test-host",
        environment: "test",
        reason: "oidc reset test",
        request_id: "00000000-0000-0000-0000-000000000004",
    };
    neoid_authn::reset_mfa_for_operator(
        pool.clone(),
        MasterKeyRing::single(1, MASTER_KEY),
        identity_id,
        &context,
    )
    .await
    .expect("reset");

    let denied = post_form(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &app_config.client_id),
        ],
    )
    .await;
    assert!(!denied.status().is_success());
    let userinfo = app
        .clone()
        .oneshot(
            Request::get("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
}
