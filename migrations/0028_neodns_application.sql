-- NeoDNS application registration (NeoID issue #72).
--
-- The application, its permission catalogue, the three organization roles and a
-- public PKCE client. The client is public on purpose: NeoDNS 0.1 runs as a
-- backend for a same-origin console and PKCE is mandatory, so no secret has to
-- be committed or rotated for the initial LAN deployment. A confidential client
-- can replace it later without changing the permission model.
--
-- Idempotent: every insert uses fixed identifiers and ON CONFLICT DO NOTHING so
-- the migration is safe on databases where the rows were seeded manually.

INSERT INTO permissions (key, description, category) VALUES
    ('neodns.zone.read',     'Consultar zonas DNS',                    'neodns'),
    ('neodns.zone.write',    'Crear, actualizar y eliminar zonas DNS', 'neodns'),
    ('neodns.record.read',   'Consultar registros DNS',                'neodns'),
    ('neodns.record.write',  'Crear, actualizar y eliminar registros', 'neodns'),
    ('neodns.settings.read', 'Consultar la configuración de NeoDNS',   'neodns'),
    ('neodns.settings.write','Modificar la configuración de NeoDNS',   'neodns'),
    ('neodns.admin',         'Administración avanzada de NeoDNS',      'neodns')
ON CONFLICT (key) DO NOTHING;

INSERT INTO scopes (key, description, claims) VALUES
    ('neodns.zone.read',     'Consultar zonas DNS',                    ARRAY['permissions']),
    ('neodns.zone.write',    'Crear, actualizar y eliminar zonas DNS', ARRAY['permissions']),
    ('neodns.record.read',   'Consultar registros DNS',                ARRAY['permissions']),
    ('neodns.record.write',  'Crear, actualizar y eliminar registros', ARRAY['permissions']),
    ('neodns.settings.read', 'Consultar la configuración de NeoDNS',   ARRAY['permissions']),
    ('neodns.settings.write','Modificar la configuración de NeoDNS',   ARRAY['permissions']),
    ('neodns.admin',         'Administración avanzada de NeoDNS',      ARRAY['permissions'])
ON CONFLICT (key) DO NOTHING;

INSERT INTO applications (id, organization_id, slug, name, description, access_policy)
SELECT '0199a000-0000-7000-8000-000000000001'::uuid,
       o.id,
       'neodns',
       'NeoDNS',
       'Gestión de zonas y registros DNS del homelab',
       'roles'
  FROM organizations o
 WHERE o.slug = 'homelab'
ON CONFLICT DO NOTHING;

INSERT INTO application_permissions (application_id, permission_key)
SELECT a.id, p.key
  FROM applications a
  JOIN permissions p ON p.category = 'neodns'
 WHERE a.slug = 'neodns'
ON CONFLICT DO NOTHING;

INSERT INTO roles (id, organization_id, key, name, description, is_system)
SELECT v.id, o.id, v.key, v.name, v.description, false
  FROM (VALUES
        ('0199a000-0000-7000-8000-000000000011'::uuid, 'neodns-viewer',
         'NeoDNS viewer', 'Lectura de zonas, registros y configuración de NeoDNS'),
        ('0199a000-0000-7000-8000-000000000012'::uuid, 'neodns-editor',
         'NeoDNS editor', 'Lectura y edición de zonas y registros de NeoDNS'),
        ('0199a000-0000-7000-8000-000000000013'::uuid, 'neodns-admin',
         'NeoDNS admin', 'Administración completa de NeoDNS')
       ) AS v(id, key, name, description)
  JOIN organizations o ON o.slug = 'homelab'
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (role_id, permission_key)
SELECT r.id, m.permission_key
  FROM roles r
  JOIN organizations o ON o.id = r.organization_id
  JOIN (VALUES
        ('neodns-viewer', 'neodns.zone.read'),
        ('neodns-viewer', 'neodns.record.read'),
        ('neodns-viewer', 'neodns.settings.read'),
        ('neodns-editor', 'neodns.zone.read'),
        ('neodns-editor', 'neodns.zone.write'),
        ('neodns-editor', 'neodns.record.read'),
        ('neodns-editor', 'neodns.record.write'),
        ('neodns-editor', 'neodns.settings.read'),
        ('neodns-admin', 'neodns.zone.read'),
        ('neodns-admin', 'neodns.zone.write'),
        ('neodns-admin', 'neodns.record.read'),
        ('neodns-admin', 'neodns.record.write'),
        ('neodns-admin', 'neodns.settings.read'),
        ('neodns-admin', 'neodns.settings.write'),
        ('neodns-admin', 'neodns.admin')
       ) AS m(role_key, permission_key) ON m.role_key = r.key
 WHERE o.slug = 'homelab'
ON CONFLICT DO NOTHING;

INSERT INTO application_role_access (organization_id, application_id, role_id)
SELECT o.id, a.id, r.id
  FROM applications a
  JOIN organizations o ON o.id = a.organization_id
  JOIN roles r ON r.organization_id = o.id
 WHERE a.slug = 'neodns'
   AND r.key IN ('neodns-viewer', 'neodns-editor', 'neodns-admin')
ON CONFLICT DO NOTHING;

INSERT INTO oauth_clients
    (id, application_id, client_id, client_secret_hash, client_type,
     token_endpoint_auth_method, require_pkce)
SELECT '0199a000-0000-7000-8000-000000000002'::uuid,
       a.id,
       'neodns',
       NULL,
       'public',
       'none',
       true
  FROM applications a
 WHERE a.slug = 'neodns'
ON CONFLICT DO NOTHING;

INSERT INTO client_redirect_uris (id, client_id, uri, kind)
SELECT gen_random_uuid(), c.id, v.uri, v.kind
  FROM oauth_clients c
  JOIN (VALUES
        ('https://10.0.1.10:8444/v1/auth/callback', 'redirect'),
        ('https://neodns.home.arpa:8444/v1/auth/callback', 'redirect'),
        ('https://10.0.1.10:8444/', 'post_logout'),
        ('https://neodns.home.arpa:8444/', 'post_logout')
       ) AS v(uri, kind) ON true
 WHERE c.client_id = 'neodns'
ON CONFLICT DO NOTHING;

INSERT INTO client_allowed_scopes (client_id, scope_key)
SELECT c.id, s.key
  FROM oauth_clients c
  JOIN scopes s ON s.key IN (
        'openid', 'profile', 'email', 'offline_access', 'neoid.permissions',
        'neodns.zone.read', 'neodns.zone.write',
        'neodns.record.read', 'neodns.record.write',
        'neodns.settings.read', 'neodns.settings.write',
        'neodns.admin'
       )
 WHERE c.client_id = 'neodns'
ON CONFLICT DO NOTHING;

-- Existing organization owners receive the NeoDNS admin role so issue #72 is
-- usable immediately. Other members are granted roles from the NeoID console.
INSERT INTO membership_roles (organization_id, membership_id, role_id, granted_by)
SELECT o.id, m.id, target.id, NULL
  FROM organizations o
  JOIN memberships m ON m.organization_id = o.id AND m.status = 'active'
  JOIN membership_roles owner_membership
    ON owner_membership.membership_id = m.id
  JOIN roles owner_role
    ON owner_role.id = owner_membership.role_id AND owner_role.key = 'owner'
  JOIN roles target
    ON target.organization_id = o.id AND target.key = 'neodns-admin'
 WHERE o.slug = 'homelab'
ON CONFLICT DO NOTHING;
