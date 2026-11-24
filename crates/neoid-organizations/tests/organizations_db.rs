//! Database-backed organization tests.
//!
//! Ignored by default; CI runs them after migrating an empty database:
//! `TEST_DATABASE_URL=... cargo test -p neoid-organizations -- --ignored`.

use neoid_organizations::{
    NewOrganization, OrganizationError, OrganizationPolicy, OrganizationService,
    OrganizationStatus, Slug,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect to PostgreSQL")
}

fn unique_slug() -> Slug {
    Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn creates_and_reads_an_organization() {
    let pool = pool().await;
    let service = OrganizationService::new(pool);
    let slug = unique_slug();
    let policy = OrganizationPolicy {
        mfa_required: true,
        allowed_email_domains: vec!["ACME.com".to_owned()],
        ..OrganizationPolicy::default()
    };

    let created = service
        .create(NewOrganization {
            slug: slug.clone(),
            name: "  Acme Labs  ".to_owned(),
            policy,
        })
        .await
        .expect("create");
    assert_eq!(created.name, "Acme Labs");
    assert_eq!(created.status, OrganizationStatus::Active);

    let found = service
        .find_by_slug(&slug)
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(found, created);
    assert!(found.policy.mfa_required);
    assert_eq!(
        found.policy.allowed_email_domains,
        vec!["acme.com".to_owned()]
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_a_duplicate_slug() {
    let pool = pool().await;
    let service = OrganizationService::new(pool);
    let slug = unique_slug();

    service
        .create(NewOrganization {
            slug: slug.clone(),
            name: "Acme".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("first");

    let error = service
        .create(NewOrganization {
            slug,
            name: "Acme again".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect_err("duplicate");
    assert!(matches!(error, OrganizationError::SlugTaken), "{error}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn returns_none_for_an_unknown_slug() {
    let pool = pool().await;
    let service = OrganizationService::new(pool);
    assert!(
        service
            .find_by_slug(&unique_slug())
            .await
            .expect("query")
            .is_none()
    );
}
