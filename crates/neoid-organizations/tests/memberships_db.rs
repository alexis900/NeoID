//! Database-backed membership and invitation tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-organizations -- --ignored`

use std::sync::{Arc, Mutex};

use neoid_identity::{EmailAddress, IdentityService, Mailer, MailerError, Registration};
use neoid_organizations::{
    MembershipError, MembershipService, MembershipStatus, NewOrganization, OrganizationPolicy,
    OrganizationService, Slug,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Default)]
struct CapturingMailer {
    invitations: Mutex<Vec<(String, String)>>,
}

impl Mailer for CapturingMailer {
    fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    fn send_invitation(
        &self,
        to: &str,
        token: &str,
        _organization: &str,
    ) -> Result<(), MailerError> {
        self.invitations
            .lock()
            .expect("mailer lock")
            .push((to.to_owned(), token.to_owned()));
        Ok(())
    }
}

impl CapturingMailer {
    fn last_token(&self) -> String {
        self.invitations
            .lock()
            .expect("mailer lock")
            .last()
            .expect("an invitation")
            .1
            .clone()
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect to PostgreSQL")
}

async fn organization(service: &OrganizationService) -> Uuid {
    service
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug"),
            name: "Acme".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization")
        .id
}

async fn verified_identity(pool: &PgPool) -> (Uuid, EmailAddress) {
    let email =
        EmailAddress::parse(&format!("user-{}@example.com", Uuid::now_v7())).expect("email");
    let identity = IdentityService::new(pool.clone(), Arc::new(CapturingMailer::default()));
    let id = identity
        .register(Registration::new(email.clone()))
        .await
        .expect("identity");
    // Mark the email as verified directly: mail delivery is out of scope here.
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("verify");
    (id, email)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn one_identity_joins_two_organizations_without_duplication() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;

    for _ in 0..2 {
        let organization_id = organization(&organizations).await;
        memberships
            .invite(organization_id, &email, None)
            .await
            .expect("invite");
        memberships
            .accept(&mailer.last_token(), identity_id)
            .await
            .expect("accept");

        assert_eq!(
            memberships
                .membership_status(organization_id, identity_id)
                .await
                .expect("status"),
            Some(MembershipStatus::Active)
        );
    }

    let identities: i64 = sqlx::query_scalar("SELECT count(*) FROM identities WHERE id = $1")
        .bind(identity_id)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(identities, 1);

    let active = memberships
        .active_organizations(identity_id)
        .await
        .expect("active");
    assert_eq!(active.len(), 2);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_live_duplicate_invitations() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer);
    let (_, email) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;

    memberships
        .invite(organization_id, &email, None)
        .await
        .expect("first");
    let error = memberships
        .invite(organization_id, &email, None)
        .await
        .expect_err("duplicate");
    assert!(matches!(error, MembershipError::AlreadyInvited), "{error}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_expired_revoked_and_mismatched_invitations() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;

    let invitation_id = memberships
        .invite(organization_id, &email, None)
        .await
        .expect("invite");
    let token = mailer.last_token();
    sqlx::query(
        "UPDATE organization_invitations SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(invitation_id)
    .execute(&pool)
    .await
    .expect("expire");
    let error = memberships
        .accept(&token, identity_id)
        .await
        .expect_err("expired");
    assert!(
        matches!(error, MembershipError::InvalidInvitation),
        "{error}"
    );

    let invitation_id = memberships
        .invite(organization_id, &email, None)
        .await
        .expect("reinvite");
    memberships
        .revoke(organization_id, invitation_id)
        .await
        .expect("revoke");
    let error = memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect_err("revoked");
    assert!(
        matches!(error, MembershipError::InvalidInvitation),
        "{error}"
    );

    let other =
        EmailAddress::parse(&format!("other-{}@example.com", Uuid::now_v7())).expect("email");
    let invitation_id = memberships
        .invite(organization_id, &other, None)
        .await
        .expect("invite");
    let error = memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect_err("mismatch");
    assert!(matches!(error, MembershipError::EmailMismatch), "{error}");
    let _ = invitation_id;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn resolves_and_switches_only_active_memberships() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;

    let organization_id = organization(&organizations).await;
    memberships
        .invite(organization_id, &email, None)
        .await
        .expect("invite");
    memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect("accept");

    let scope = memberships
        .resolve_tenant(identity_id, organization_id, Some("req-resolve"))
        .await
        .expect("member");
    assert_eq!(scope.organization_id(), organization_id);

    let switched = memberships
        .switch_organization(identity_id, organization_id, Some("req-switch"))
        .await
        .expect("switch");
    assert_eq!(switched.organization_id(), organization_id);

    let foreign = organization(&organizations).await;
    let error = memberships
        .resolve_tenant(identity_id, foreign, Some("req-denied"))
        .await
        .expect_err("foreign");
    assert!(matches!(error, MembershipError::NotAMember), "{error}");

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND outcome = 'denied' AND request_id = 'req-denied'",
    )
    .bind(foreign)
    .fetch_one(&pool)
    .await
    .expect("audit count");
    assert_eq!(audited, 1);

    sqlx::query("UPDATE memberships SET status = 'suspended' WHERE organization_id = $1")
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("suspend");
    let error = memberships
        .switch_organization(identity_id, organization_id, Some("req-suspended"))
        .await
        .expect_err("suspended");
    assert!(matches!(error, MembershipError::NotAMember), "{error}");

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND action = 'tenant.switch'
            AND outcome = 'denied' AND request_id = 'req-suspended'",
    )
    .bind(organization_id)
    .fetch_one(&pool)
    .await
    .expect("audit count");
    assert_eq!(audited, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn scoped_queries_do_not_cross_tenants() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;

    let first = organization(&organizations).await;
    let second = organization(&organizations).await;
    memberships
        .invite(first, &email, None)
        .await
        .expect("invite");
    memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect("accept");

    let scope = memberships
        .resolve_tenant(identity_id, first, None)
        .await
        .expect("scope first");
    let members = memberships.list_members(&scope).await.expect("members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].identity_id, identity_id);

    let other_invitation =
        EmailAddress::parse(&format!("pending-{}@example.com", Uuid::now_v7())).expect("email");
    memberships
        .invite(second, &other_invitation, None)
        .await
        .expect("invite second");
    assert!(
        memberships
            .list_pending_invitations(&scope)
            .await
            .expect("first")
            .is_empty()
    );

    let second_scope = memberships
        .resolve_tenant(identity_id, second, None)
        .await
        .expect_err("not a member of second");
    assert!(matches!(second_scope, MembershipError::NotAMember));

    // A member of the second organization would see only its invitation.
    let (other_identity, _) = verified_identity(&pool).await;
    let scope_second = {
        // Insert the membership directly to isolate the scoped-query behavior.
        sqlx::query(
            "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
             VALUES ($1, $2, $3, 'active', now())",
        )
        .bind(Uuid::now_v7())
        .bind(second)
        .bind(other_identity)
        .execute(&pool)
        .await
        .expect("second membership");
        memberships
            .resolve_tenant(other_identity, second, None)
            .await
            .expect("scope second")
    };
    let pending = memberships
        .list_pending_invitations(&scope_second)
        .await
        .expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].email, other_invitation.original());
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn invitation_creation_is_rate_limited_per_actor() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer);
    let (identity_id, _) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;

    for index in 0..10 {
        let email = EmailAddress::parse(&format!("limit-{index}-{}@example.com", Uuid::now_v7()))
            .expect("email");
        memberships
            .invite(organization_id, &email, Some(identity_id))
            .await
            .expect("invite");
    }

    let email =
        EmailAddress::parse(&format!("limit-{}@example.com", Uuid::now_v7())).expect("email");
    let error = memberships
        .invite(organization_id, &email, Some(identity_id))
        .await
        .expect_err("rate limited");
    assert!(matches!(error, MembershipError::RateLimited), "{error}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn suspended_organizations_cannot_be_resolved_or_invited() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer);
    let (identity_id, _) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;

    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization_id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("suspend");

    let resolution = memberships
        .resolve_tenant(identity_id, organization_id, None)
        .await;
    assert!(matches!(resolution, Err(MembershipError::NotAMember)));

    let switch = memberships
        .switch_organization(identity_id, organization_id, None)
        .await;
    assert!(matches!(switch, Err(MembershipError::NotAMember)));

    let active = organizations
        .active_for_identity(identity_id)
        .await
        .expect("active organizations");
    assert!(active.is_empty());

    let email =
        EmailAddress::parse(&format!("suspended-{}@example.com", Uuid::now_v7())).expect("email");
    let invite = memberships
        .invite(organization_id, &email, Some(identity_id))
        .await;
    assert!(matches!(invite, Err(MembershipError::OrganizationNotFound)));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_invitations_cannot_exceed_the_hourly_limit() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer);
    let (identity_id, _) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;
    let mut tasks = Vec::new();
    for index in 0..20 {
        let service = memberships.clone();
        let email = EmailAddress::parse(&format!("burst-{index}-{}@example.com", Uuid::now_v7()))
            .expect("email");
        tasks.push(tokio::spawn(async move {
            service
                .invite(organization_id, &email, Some(identity_id))
                .await
        }));
    }
    let mut accepted = 0;
    let mut limited = 0;
    for task in tasks {
        match task.await.expect("join") {
            Ok(_) => accepted += 1,
            Err(MembershipError::RateLimited) => limited += 1,
            Err(error) => panic!("unexpected error: {error}"),
        }
    }
    assert_eq!(accepted, 10);
    assert_eq!(limited, 10);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn suspended_memberships_cannot_be_reactivated_by_invitation() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;
    memberships
        .invite(organization_id, &email, None)
        .await
        .expect("invite");
    memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect("accept");
    sqlx::query(
        "UPDATE memberships SET status = 'suspended'
          WHERE organization_id = $1 AND identity_id = $2",
    )
    .bind(organization_id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("suspend");
    memberships
        .invite(organization_id, &email, None)
        .await
        .expect("reinvite");
    let error = memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect_err("suspended");
    assert!(
        matches!(error, MembershipError::InactiveMembership),
        "{error}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn invitation_acceptance_assigns_the_default_role() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let mailer = Arc::new(CapturingMailer::default());
    let memberships = MembershipService::new(pool.clone(), mailer.clone());
    let (identity_id, email) = verified_identity(&pool).await;
    let organization_id = organization(&organizations).await;
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, key, name)
         VALUES ($1, $2, $3, 'Custom')",
    )
    .bind(role_id)
    .bind(organization_id)
    .bind(format!("custom-{}", role_id.simple()))
    .execute(&pool)
    .await
    .expect("role");
    sqlx::query("UPDATE organizations SET default_role_id = $2 WHERE id = $1")
        .bind(organization_id)
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("default role");
    memberships
        .invite(organization_id, &email, None)
        .await
        .expect("invite");
    let accepted = memberships
        .accept(&mailer.last_token(), identity_id)
        .await
        .expect("accept");
    let roles: Vec<Uuid> = sqlx::query_scalar(
        "SELECT role_id FROM membership_roles WHERE organization_id = $1 AND membership_id = $2",
    )
    .bind(organization_id)
    .bind(accepted.membership_id)
    .fetch_all(&pool)
    .await
    .expect("roles");
    assert_eq!(roles, vec![role_id]);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn default_role_must_belong_to_the_organization() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let first = organization(&organizations).await;
    let second = organization(&organizations).await;
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, key, name)
         VALUES ($1, $2, $3, 'Foreign')",
    )
    .bind(role_id)
    .bind(second)
    .bind(format!("foreign-{}", role_id.simple()))
    .execute(&pool)
    .await
    .expect("role");
    let error = sqlx::query("UPDATE organizations SET default_role_id = $2 WHERE id = $1")
        .bind(first)
        .bind(role_id)
        .execute(&pool)
        .await
        .expect_err("foreign role");
    assert!(error.to_string().contains("default_role_id"));
}
