-- NeoDNS application contract alignment (NeoID issue #204).
--
-- 0028 seeded seven permissions, a role matrix without the services and
-- publication permissions, and a public PKCE client. NeoDNS 0.5 exposes eleven
-- permissions and its production profile requires a confidential client, so
-- the catalogue and the roles are completed here for databases that already
-- applied 0028.
--
-- The OAuth client is not converted here: a confidential client needs a secret
-- generated and shown once by the console, and migration files cannot carry
-- secret material. The public client seeded by 0028 is removed only while it is
-- still the untouched seed (no consents, codes or refresh families); otherwise
-- it is left in place so a running deployment keeps working, and the operator
-- registers the confidential client from the console.
--
-- Idempotent: every insert uses ON CONFLICT DO NOTHING.

INSERT INTO permissions (key, description, category) VALUES
    ('neodns.services.read',       'Abrir la vista de servicios y su estado básico', 'neodns'),
    ('neodns.publication.read',    'Ver el estado de publicación y el drift por zona', 'neodns'),
    ('neodns.publication.retry',   'Forzar la reaplicación del snapshot',            'neodns'),
    ('neodns.publication.control', 'Congelar, reanudar y controlar el agente',       'neodns')
ON CONFLICT (key) DO NOTHING;

INSERT INTO scopes (key, description, claims) VALUES
    ('neodns.services.read',       'Abrir la vista de servicios y su estado básico', ARRAY['permissions']),
    ('neodns.publication.read',    'Ver el estado de publicación y el drift por zona', ARRAY['permissions']),
    ('neodns.publication.retry',   'Forzar la reaplicación del snapshot',            ARRAY['permissions']),
    ('neodns.publication.control', 'Congelar, reanudar y controlar el agente',       ARRAY['permissions'])
ON CONFLICT (key) DO NOTHING;

INSERT INTO application_permissions (application_id, permission_key)
SELECT a.id, p.key
  FROM applications a
  JOIN permissions p ON p.category = 'neodns'
 WHERE a.slug = 'neodns'
ON CONFLICT DO NOTHING;

-- Full matrix from `neodns-core::permissions`: viewer reads zones, records,
-- settings, services and publication; editor adds the write scopes; admin adds
-- settings.write, publication.retry, publication.control and admin.
INSERT INTO role_permissions (role_id, permission_key)
SELECT r.id, m.permission_key
  FROM roles r
  JOIN organizations o ON o.id = r.organization_id
  JOIN (VALUES
        ('neodns-viewer',  'neodns.zone.read'),
        ('neodns-viewer',  'neodns.record.read'),
        ('neodns-viewer',  'neodns.settings.read'),
        ('neodns-viewer',  'neodns.services.read'),
        ('neodns-viewer',  'neodns.publication.read'),
        ('neodns-editor',  'neodns.zone.read'),
        ('neodns-editor',  'neodns.zone.write'),
        ('neodns-editor',  'neodns.record.read'),
        ('neodns-editor',  'neodns.record.write'),
        ('neodns-editor',  'neodns.settings.read'),
        ('neodns-editor',  'neodns.services.read'),
        ('neodns-editor',  'neodns.publication.read'),
        ('neodns-admin',   'neodns.zone.read'),
        ('neodns-admin',   'neodns.zone.write'),
        ('neodns-admin',   'neodns.record.read'),
        ('neodns-admin',   'neodns.record.write'),
        ('neodns-admin',   'neodns.settings.read'),
        ('neodns-admin',   'neodns.settings.write'),
        ('neodns-admin',   'neodns.services.read'),
        ('neodns-admin',   'neodns.publication.read'),
        ('neodns-admin',   'neodns.publication.retry'),
        ('neodns-admin',   'neodns.publication.control'),
        ('neodns-admin',   'neodns.admin')
       ) AS m(role_key, permission_key) ON m.role_key = r.key
 WHERE o.slug = 'homelab'
ON CONFLICT DO NOTHING;

INSERT INTO client_allowed_scopes (client_id, scope_key)
SELECT c.id, s.key
  FROM oauth_clients c
  JOIN scopes s ON s.key IN (
        'openid', 'profile', 'email', 'offline_access', 'neoid.permissions',
        'neodns.zone.read', 'neodns.zone.write',
        'neodns.record.read', 'neodns.record.write',
        'neodns.settings.read', 'neodns.settings.write',
        'neodns.services.read',
        'neodns.publication.read', 'neodns.publication.retry',
        'neodns.publication.control',
        'neodns.admin'
       )
 WHERE c.client_id = 'neodns'
ON CONFLICT DO NOTHING;

DELETE FROM oauth_clients c
 WHERE c.id = '0199a000-0000-7000-8000-000000000002'::uuid
   AND c.client_id = 'neodns'
   AND c.client_type = 'public'
   AND c.client_secret_hash IS NULL
   AND NOT EXISTS (
        SELECT 1 FROM consents s WHERE s.client_id = c.id
       )
   AND NOT EXISTS (
        SELECT 1 FROM authorization_codes a WHERE a.client_id = c.id
       )
   AND NOT EXISTS (
        SELECT 1 FROM refresh_token_families f WHERE f.client_id = c.id
       );
