//! Database-backed authorization tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authz -- --ignored`

use std::collections::BTreeSet;

use neoid_authz::{AuthorizationService, AuthzError, system_role_permissions};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect")
}

async fn organization(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Org')")
        .bind(id)
        .bind(format!("org-{id}"))
        .execute(pool)
        .await
        .expect("organization");
    id
}

async fn identity(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO identities (id, status, display_name, locale)
         VALUES ($1, 'active', $2, 'es')",
    )
    .bind(id)
    .bind(name)
    .execute(pool)
    .await
    .expect("identity");
    id
}

async fn membership(pool: &PgPool, organization_id: Uuid, identity_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(id)
    .bind(organization_id)
    .bind(identity_id)
    .execute(pool)
    .await
    .expect("membership");
    id
}

async fn role_id(pool: &PgPool, organization_id: Uuid, key: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM roles WHERE organization_id = $1 AND key = $2")
        .bind(organization_id)
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("role")
}

async fn grant(pool: &PgPool, organization_id: Uuid, membership_id: Uuid, role_id: Uuid) {
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         VALUES ($1, $2, $3)",
    )
    .bind(organization_id)
    .bind(membership_id)
    .bind(role_id)
    .execute(pool)
    .await
    .expect("grant");
}

struct Fixture {
    pool: PgPool,
    authz: AuthorizationService,
    org: Uuid,
    other_org: Uuid,
    owner_identity: Uuid,
    owner_membership: Uuid,
    member_identity: Uuid,
    member_membership: Uuid,
    other_membership: Uuid,
}

async fn fixture() -> Fixture {
    let pool = pool().await;
    let authz = AuthorizationService::new(pool.clone());
    let org = organization(&pool).await;
    let other_org = organization(&pool).await;
    let owner_identity = identity(&pool, "Owner").await;
    let owner_membership = membership(&pool, org, owner_identity).await;
    let member_identity = identity(&pool, "Member").await;
    let member_membership = membership(&pool, org, member_identity).await;
    let other_identity = identity(&pool, "Other").await;
    let other_membership = membership(&pool, other_org, other_identity).await;

    let owner_role = role_id(&pool, org, "owner").await;
    grant(&pool, org, owner_membership, owner_role).await;
    let member_role = role_id(&pool, org, "member").await;
    grant(&pool, org, member_membership, member_role).await;
    let other_owner = role_id(&pool, other_org, "owner").await;
    grant(&pool, other_org, other_membership, other_owner).await;

    Fixture {
        pool,
        authz,
        org,
        other_org,
        owner_identity,
        owner_membership,
        member_identity,
        member_membership,
        other_membership,
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn catalog_matches_the_database() {
    let fixture = fixture().await;
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT key FROM permissions WHERE category IN ('platform', 'org')")
            .fetch_all(&fixture.pool)
            .await
            .expect("permissions");
    let database: BTreeSet<String> = rows.into_iter().collect();
    let code: BTreeSet<String> = neoid_authz::PERMISSIONS
        .iter()
        .map(|permission| permission.key.to_owned())
        .collect();
    assert_eq!(database, code);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn system_roles_match_the_catalog() {
    let fixture = fixture().await;
    let roles = fixture.authz.list_roles(fixture.org).await.expect("roles");
    assert_eq!(roles.len(), 3);
    for role in &roles {
        let expected = system_role_permissions(&role.key).expect("system role");
        assert_eq!(
            role.permissions.iter().cloned().collect::<BTreeSet<_>>(),
            expected
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
        );
    }
    let owner = roles
        .iter()
        .find(|role| role.key == "owner")
        .expect("owner");
    assert_eq!(owner.permissions.len(), 18);

    assert!(
        fixture
            .authz
            .is_last_owner(fixture.owner_identity)
            .await
            .expect("last owner")
    );
    let second = identity(&fixture.pool, "Second owner").await;
    let second_membership = membership(&fixture.pool, fixture.org, second).await;
    grant(&fixture.pool, fixture.org, second_membership, owner.id).await;
    assert!(
        !fixture
            .authz
            .is_last_owner(fixture.owner_identity)
            .await
            .expect("not last owner")
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn custom_roles_and_groups_grant_permissions() {
    let fixture = fixture().await;
    let role = fixture
        .authz
        .create_role(
            fixture.org,
            fixture.owner_identity,
            "dns-editor",
            "DNS editor",
            "Gestiona grupos",
            &["org.group.manage".to_owned()],
            Some("req-role"),
        )
        .await
        .expect("role");
    assert_eq!(role.permissions, vec!["org.group.manage".to_owned()]);

    fixture
        .authz
        .assign_role(
            fixture.org,
            fixture.owner_identity,
            fixture.member_membership,
            role.id,
            Some("req-assign"),
        )
        .await
        .expect("assign");
    assert!(
        fixture
            .authz
            .effective_permissions(fixture.member_identity, fixture.org)
            .await
            .expect("permissions")
            .contains("org.group.manage")
    );

    let group = fixture
        .authz
        .create_group(
            fixture.org,
            fixture.owner_identity,
            "dns-team",
            "DNS team",
            "",
            Some("req-group"),
        )
        .await
        .expect("group");
    fixture
        .authz
        .add_group_member(
            fixture.org,
            fixture.owner_identity,
            group.id,
            fixture.member_membership,
            Some("req-member"),
        )
        .await
        .expect("add member");
    fixture
        .authz
        .assign_group_role(
            fixture.org,
            fixture.owner_identity,
            group.id,
            role.id,
            Some("req-group-role"),
        )
        .await
        .expect("group role");
    let members = fixture
        .authz
        .group_members(fixture.org, group.id)
        .await
        .expect("members");
    assert_eq!(members.len(), 1);
    let group_roles = fixture
        .authz
        .group_roles(fixture.org, group.id)
        .await
        .expect("group roles");
    assert_eq!(group_roles.len(), 1);

    let owner_role = role_id(&fixture.pool, fixture.org, "owner").await;
    let error = fixture
        .authz
        .assign_group_role(
            fixture.org,
            fixture.owner_identity,
            group.id,
            owner_role,
            None,
        )
        .await
        .expect_err("owner via group");
    assert!(matches!(error, AuthzError::Validation(_)));
    assert!(
        fixture
            .authz
            .effective_permissions(fixture.member_identity, fixture.org)
            .await
            .expect("permissions")
            .contains("org.group.manage")
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn denies_without_permission_and_audits() {
    let fixture = fixture().await;
    let error = fixture
        .authz
        .require(
            fixture.member_identity,
            fixture.org,
            "org.role.manage",
            Some("req-denied"),
        )
        .await
        .expect_err("denied");
    assert!(matches!(error, AuthzError::Forbidden));

    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'access.denied' AND outcome = 'denied'
            AND organization_id = $1 AND resource = 'org.role.manage'",
    )
    .bind(fixture.org)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn prevents_cross_tenant_and_amplification() {
    let fixture = fixture().await;
    let other_owner = role_id(&fixture.pool, fixture.other_org, "owner").await;
    let error = fixture
        .authz
        .assign_role(
            fixture.org,
            fixture.owner_identity,
            fixture.other_membership,
            other_owner,
            None,
        )
        .await
        .expect_err("cross tenant");
    assert!(matches!(
        error,
        AuthzError::NotFound | AuthzError::Amplification
    ));

    let own_owner = role_id(&fixture.pool, fixture.org, "owner").await;
    let error = fixture
        .authz
        .assign_role(
            fixture.org,
            fixture.member_identity,
            fixture.member_membership,
            own_owner,
            None,
        )
        .await
        .expect_err("amplification");
    assert!(matches!(error, AuthzError::Amplification));

    assert!(
        fixture
            .authz
            .effective_permissions(fixture.member_identity, fixture.other_org)
            .await
            .expect("permissions")
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn prevents_group_membership_amplification() {
    let fixture = fixture().await;
    let role = fixture
        .authz
        .create_role(
            fixture.org,
            fixture.owner_identity,
            "auditor",
            "Auditor",
            "",
            &["org.role.manage".to_owned()],
            None,
        )
        .await
        .expect("role");
    let group = fixture
        .authz
        .create_group(
            fixture.org,
            fixture.owner_identity,
            "audit-team",
            "Audit team",
            "",
            None,
        )
        .await
        .expect("group");
    fixture
        .authz
        .assign_group_role(fixture.org, fixture.owner_identity, group.id, role.id, None)
        .await
        .expect("group role");

    let error = fixture
        .authz
        .add_group_member(
            fixture.org,
            fixture.member_identity,
            group.id,
            fixture.member_membership,
            None,
        )
        .await
        .expect_err("amplification");
    assert!(matches!(error, AuthzError::Amplification));
    assert!(
        !fixture
            .authz
            .effective_permissions(fixture.member_identity, fixture.org)
            .await
            .expect("permissions")
            .contains("org.role.manage")
    );

    fixture
        .authz
        .add_group_member(
            fixture.org,
            fixture.owner_identity,
            group.id,
            fixture.owner_membership,
            None,
        )
        .await
        .expect("owner can join");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn protects_the_last_owner() {
    let fixture = fixture().await;
    let owner_role = role_id(&fixture.pool, fixture.org, "owner").await;
    let error = fixture
        .authz
        .unassign_role(
            fixture.org,
            fixture.owner_identity,
            fixture.owner_membership,
            owner_role,
            None,
        )
        .await
        .expect_err("last owner");
    assert!(matches!(error, AuthzError::LastOwner));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn revoking_roles_requires_the_permissions_being_removed() {
    let fixture = fixture().await;
    let admin_role = role_id(&fixture.pool, fixture.org, "admin").await;
    grant(
        &fixture.pool,
        fixture.org,
        fixture.member_membership,
        admin_role,
    )
    .await;

    // A second owner keeps the last-owner guard from masking the check.
    let second_owner_identity = identity(&fixture.pool, "Second owner").await;
    let second_owner_membership =
        membership(&fixture.pool, fixture.org, second_owner_identity).await;
    let owner_role = role_id(&fixture.pool, fixture.org, "owner").await;
    grant(
        &fixture.pool,
        fixture.org,
        second_owner_membership,
        owner_role,
    )
    .await;

    // The sensitive role lives on a third member, never on the admin actor.
    let third_identity = identity(&fixture.pool, "Third member").await;
    let third_membership = membership(&fixture.pool, fixture.org, third_identity).await;
    let member_role = role_id(&fixture.pool, fixture.org, "member").await;
    grant(&fixture.pool, fixture.org, third_membership, member_role).await;

    let sensitive = fixture
        .authz
        .create_role(
            fixture.org,
            fixture.owner_identity,
            "sensitive",
            "Sensitive",
            "",
            &["org.role.manage".to_owned()],
            None,
        )
        .await
        .expect("role");
    fixture
        .authz
        .assign_role(
            fixture.org,
            fixture.owner_identity,
            third_membership,
            sensitive.id,
            None,
        )
        .await
        .expect("assign");

    // The admin lacks org.role.manage, so it cannot revoke a role that grants it.
    let error = fixture
        .authz
        .unassign_role(
            fixture.org,
            fixture.member_identity,
            third_membership,
            sensitive.id,
            None,
        )
        .await
        .expect_err("amplification");
    assert!(matches!(error, AuthzError::Amplification));

    // Nor can it strip the owner role from another owner.
    let error = fixture
        .authz
        .unassign_role(
            fixture.org,
            fixture.member_identity,
            second_owner_membership,
            owner_role,
            None,
        )
        .await
        .expect_err("owner amplification");
    assert!(matches!(error, AuthzError::Amplification));

    // The owner can revoke the sensitive role.
    fixture
        .authz
        .unassign_role(
            fixture.org,
            fixture.owner_identity,
            third_membership,
            sensitive.id,
            None,
        )
        .await
        .expect("owner revokes");

    // Revoking through a group also requires the group's permissions.
    let group = fixture
        .authz
        .create_group(
            fixture.org,
            fixture.owner_identity,
            "audit-team",
            "Audit team",
            "",
            None,
        )
        .await
        .expect("group");
    fixture
        .authz
        .assign_group_role(
            fixture.org,
            fixture.owner_identity,
            group.id,
            sensitive.id,
            None,
        )
        .await
        .expect("group role");
    fixture
        .authz
        .add_group_member(
            fixture.org,
            fixture.owner_identity,
            group.id,
            third_membership,
            None,
        )
        .await
        .expect("group member");

    let error = fixture
        .authz
        .remove_group_member(
            fixture.org,
            fixture.member_identity,
            group.id,
            third_membership,
            None,
        )
        .await
        .expect_err("group member amplification");
    assert!(matches!(error, AuthzError::Amplification));

    let error = fixture
        .authz
        .unassign_group_role(
            fixture.org,
            fixture.member_identity,
            group.id,
            sensitive.id,
            None,
        )
        .await
        .expect_err("group role amplification");
    assert!(matches!(error, AuthzError::Amplification));

    // The owner can do both.
    fixture
        .authz
        .remove_group_member(
            fixture.org,
            fixture.owner_identity,
            group.id,
            third_membership,
            None,
        )
        .await
        .expect("owner removes member");
    fixture
        .authz
        .unassign_group_role(
            fixture.org,
            fixture.owner_identity,
            group.id,
            sensitive.id,
            None,
        )
        .await
        .expect("owner removes role");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn matrix_role_permission_is_complete() {
    let fixture = fixture().await;
    let admin_identity = identity(&fixture.pool, "Admin").await;
    let admin_membership = membership(&fixture.pool, fixture.org, admin_identity).await;
    let admin_role = role_id(&fixture.pool, fixture.org, "admin").await;
    grant(&fixture.pool, fixture.org, admin_membership, admin_role).await;

    let identity = |role: &str| match role {
        "owner" => fixture.owner_identity,
        "admin" => admin_identity,
        _ => fixture.member_identity,
    };
    let organization_permissions = neoid_authz::PERMISSIONS
        .iter()
        .filter(|permission| permission.category == "org")
        .map(|permission| permission.key)
        .collect::<Vec<_>>();
    assert!(organization_permissions.len() >= 18);

    for role in ["owner", "admin", "member"] {
        let expected = system_role_permissions(role).expect("role");
        for permission in &organization_permissions {
            let allowed = fixture
                .authz
                .require(identity(role), fixture.org, permission, Some("matrix"))
                .await
                .is_ok();
            assert_eq!(
                allowed,
                expected.contains(permission),
                "role={role} permission={permission}"
            );
        }
    }

    // Every organization permission is granted by at least one system role.
    let owner = system_role_permissions("owner").expect("owner");
    for permission in organization_permissions {
        assert!(owner.contains(&permission), "{permission}");
    }
}
