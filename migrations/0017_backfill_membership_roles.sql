-- Existing deployments need their memberships linked to the seeded roles.

-- Platform administrators own the organizations where they are active members.
INSERT INTO membership_roles (organization_id, membership_id, role_id)
SELECT m.organization_id, m.id, r.id
  FROM memberships m
  JOIN platform_admins a ON a.identity_id = m.identity_id
  JOIN roles r ON r.organization_id = m.organization_id AND r.key = 'owner'
 WHERE m.status = 'active'
ON CONFLICT (membership_id, role_id) DO NOTHING;

-- Every organization without an owner gets its earliest active member as owner.
WITH without_owner AS (
    SELECT o.id
      FROM organizations o
     WHERE NOT EXISTS (
           SELECT 1
             FROM membership_roles mr
             JOIN roles r ON r.id = mr.role_id
            WHERE mr.organization_id = o.id AND r.key = 'owner'
     )
),
candidates AS (
    SELECT m.organization_id, m.id,
           row_number() OVER (
               PARTITION BY m.organization_id
               ORDER BY m.joined_at NULLS LAST, m.created_at, m.id
           ) AS position
      FROM memberships m
      JOIN without_owner o ON o.id = m.organization_id
     WHERE m.status = 'active'
)
INSERT INTO membership_roles (organization_id, membership_id, role_id)
SELECT c.organization_id, c.id, r.id
  FROM candidates c
  JOIN roles r ON r.organization_id = c.organization_id AND r.key = 'owner'
 WHERE c.position = 1
ON CONFLICT (membership_id, role_id) DO NOTHING;

-- Remaining active memberships keep the read-only member role.
INSERT INTO membership_roles (organization_id, membership_id, role_id)
SELECT m.organization_id, m.id, r.id
  FROM memberships m
  JOIN roles r ON r.organization_id = m.organization_id AND r.key = 'member'
 WHERE m.status = 'active'
   AND NOT EXISTS (
       SELECT 1 FROM membership_roles mr WHERE mr.membership_id = m.id
   )
ON CONFLICT (membership_id, role_id) DO NOTHING;
