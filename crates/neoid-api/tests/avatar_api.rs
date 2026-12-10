//! HTTP tests for profile image upload, removal and public retrieval.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_identity::{AvatarStore, DiscardingMailer, EmailAddress, IdentityService, Registration};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIF";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect to PostgreSQL")
}

async fn fixture() -> (PgPool, Router, String, Uuid) {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("avatar-{}@example.com", Uuid::now_v7())).expect("email");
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

    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO sessions
            (id, identity_id, token_hash, idle_expires_at, absolute_expires_at)
         VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '2 hours')",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(hash.as_slice())
    .execute(&pool)
    .await
    .expect("session");

    let directory = std::env::temp_dir().join(format!("neoid-avatar-{}", Uuid::now_v7()));
    let store = AvatarStore::new(&directory, 2 * 1024 * 1024).expect("store");
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_admin_mfa_required(false)
        .with_csrf(false)
        .with_issuer_origin("https://id.example.test".to_owned())
        .with_avatar_store(store);
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        4000,
    ))));
    (pool, app, format!("neoid_session={token}"), identity_id)
}

async fn body_bytes(response: axum::response::Response<Body>) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec()
}

async fn body_json(response: axum::response::Response<Body>) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("json")
}

fn upload(cookie: &str, content_type: &str, body: Vec<u8>) -> Request<Body> {
    Request::put("/v1/auth/avatar")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .expect("request")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn uploads_serves_replaces_in_place_and_removes() {
    let (_pool, app, cookie, _identity) = fixture().await;

    let response = app
        .clone()
        .oneshot(upload(&cookie, "image/png", PNG.to_vec()))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let created = body_json(response).await;
    let url = created["url"].as_str().expect("url").to_owned();
    assert!(url.starts_with("https://id.example.test/avatars/"), "{url}");
    assert_eq!(created["content_type"], "image/png");
    let path = url
        .strip_prefix("https://id.example.test")
        .expect("path")
        .to_owned();

    let image = app
        .clone()
        .oneshot(Request::get(&path).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(image.status(), StatusCode::OK);
    assert_eq!(
        image.headers().get(header::CONTENT_TYPE).expect("type"),
        "image/png"
    );
    assert_eq!(
        image.headers().get(header::CACHE_CONTROL).expect("cache"),
        "public, max-age=300"
    );
    let first_etag = image
        .headers()
        .get(header::ETAG)
        .expect("etag")
        .to_str()
        .expect("etag text")
        .to_owned();
    assert_eq!(
        image
            .headers()
            .get("cross-origin-resource-policy")
            .expect("corp"),
        "cross-origin"
    );
    assert_eq!(body_bytes(image).await, PNG);

    let session = app
        .clone()
        .oneshot(
            Request::get("/v1/auth/session")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let session = body_json(session).await;
    assert_eq!(session["avatar_url"], url);

    // Replacing the image keeps the URL and overwrites the bytes.
    let response = app
        .clone()
        .oneshot(upload(&cookie, "image/jpeg", JPEG.to_vec()))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let replaced = body_json(response).await;
    let new_url = replaced["url"].as_str().expect("url");
    assert_eq!(new_url, url, "the avatar URL must be stable");
    assert_eq!(replaced["content_type"], "image/jpeg");

    // The same URL now serves the new bytes with a different ETag.
    let new_image = app
        .clone()
        .oneshot(Request::get(&path).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(new_image.status(), StatusCode::OK);
    assert_eq!(
        new_image.headers().get(header::CONTENT_TYPE).expect("type"),
        "image/jpeg"
    );
    let replaced_etag = new_image
        .headers()
        .get(header::ETAG)
        .expect("etag")
        .to_str()
        .expect("etag text")
        .to_owned();
    assert_ne!(first_etag, replaced_etag, "the ETag must follow the bytes");
    assert_eq!(body_bytes(new_image).await, JPEG);

    // Revalidating with the current ETag avoids downloading the image again.
    let not_modified = app
        .clone()
        .oneshot(
            Request::get(&path)
                .header(header::IF_NONE_MATCH, &replaced_etag)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        not_modified
            .headers()
            .get(header::ETAG)
            .expect("etag")
            .to_str()
            .expect("etag text"),
        replaced_etag
    );

    // A stale validator gets the current bytes.
    let stale = app
        .clone()
        .oneshot(
            Request::get(&path)
                .header(header::IF_NONE_MATCH, &first_etag)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(stale.status(), StatusCode::OK);

    let removed = app
        .clone()
        .oneshot(
            Request::delete("/v1/auth/avatar")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let gone = app
        .clone()
        .oneshot(Request::get(&path).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let session = app
        .oneshot(
            Request::get("/v1/auth/session")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let session = body_json(session).await;
    assert!(session["avatar_url"].is_null());
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_anonymous_unsupported_and_oversized_uploads() {
    let (_pool, app, cookie, _identity) = fixture().await;

    let anonymous = app
        .clone()
        .oneshot(
            Request::put("/v1/auth/avatar")
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(PNG.to_vec()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let wrong_type = app
        .clone()
        .oneshot(upload(&cookie, "text/plain", PNG.to_vec()))
        .await
        .expect("response");
    assert_eq!(wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let svg = app
        .clone()
        .oneshot(upload(
            &cookie,
            "image/svg+xml",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
        ))
        .await
        .expect("response");
    assert_eq!(svg.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let mut oversized = PNG.to_vec();
    oversized.resize(2 * 1024 * 1024 + 1, 0);
    let too_large = app
        .clone()
        .oneshot(upload(&cookie, "image/png", oversized))
        .await
        .expect("response");
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let missing = app
        .clone()
        .oneshot(
            Request::get("/avatars/aaaaaaaaaaaaaaaaaaaaaa")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let malformed = app
        .oneshot(
            Request::get("/avatars/not-a-valid-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(malformed.status(), StatusCode::NOT_FOUND);
}
