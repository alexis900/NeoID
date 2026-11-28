-- Authorization: permission catalog, roles, groups and assignments.

CREATE TABLE permissions (
    key text PRIMARY KEY
        CHECK (key ~ '^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$'),
    description text NOT NULL,
    category text NOT NULL
);

CREATE TABLE roles (
    id uuid PRIMARY KEY,
    organization_id uuid REFERENCES organizations (id) ON DELETE CASCADE,
    key text NOT NULL
        CHECK (key ~ '^[a-z][a-z0-9_-]{0,62}$'),
    name text NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    description text NOT NULL DEFAULT ''
        CHECK (length(description) <= 500),
    is_system boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);

CREATE UNIQUE INDEX roles_organization_key
    ON roles (organization_id, key)
    WHERE organization_id IS NOT NULL;

CREATE UNIQUE INDEX roles_platform_key
    ON roles (key)
    WHERE organization_id IS NULL;

CREATE TABLE role_permissions (
    role_id uuid NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_key text NOT NULL REFERENCES permissions (key) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_key)
);

CREATE TABLE membership_roles (
    organization_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    role_id uuid NOT NULL,
    granted_by uuid REFERENCES identities (id) ON DELETE SET NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (membership_id, role_id),
    FOREIGN KEY (organization_id, membership_id)
        REFERENCES memberships (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, role_id)
        REFERENCES roles (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX membership_roles_role ON membership_roles (role_id);

CREATE TABLE groups (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    slug text NOT NULL
        CHECK (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'),
    name text NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    description text NOT NULL DEFAULT ''
        CHECK (length(description) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug),
    UNIQUE (organization_id, id)
);

CREATE TABLE group_members (
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    added_by uuid REFERENCES identities (id) ON DELETE SET NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, membership_id),
    FOREIGN KEY (organization_id, group_id)
        REFERENCES groups (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, membership_id)
        REFERENCES memberships (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE group_roles (
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    role_id uuid NOT NULL,
    granted_by uuid REFERENCES identities (id) ON DELETE SET NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, role_id),
    FOREIGN KEY (organization_id, group_id)
        REFERENCES groups (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, role_id)
        REFERENCES roles (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE platform_role_assignments (
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    granted_by uuid REFERENCES identities (id) ON DELETE SET NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (identity_id, role_id)
);

-- Permission catalog. Application namespaces are added by their modules.
INSERT INTO permissions (key, description, category) VALUES
    ('platform.org.create', 'Crear organizaciones', 'platform'),
    ('platform.org.archive', 'Archivar organizaciones', 'platform'),
    ('platform.admin.manage', 'Gestionar administradores de plataforma', 'platform'),
    ('platform.key.rotate', 'Rotar claves de firma', 'platform'),
    ('platform.audit.read', 'Leer la auditoría de plataforma', 'platform'),
    ('org.settings.read', 'Leer la configuración de la organización', 'org'),
    ('org.settings.update', 'Cambiar la configuración de la organización', 'org'),
    ('org.member.read', 'Leer miembros', 'org'),
    ('org.member.invite', 'Invitar miembros', 'org'),
    ('org.member.update', 'Actualizar miembros', 'org'),
    ('org.member.remove', 'Eliminar miembros', 'org'),
    ('org.group.read', 'Leer grupos', 'org'),
    ('org.group.manage', 'Gestionar grupos', 'org'),
    ('org.role.read', 'Leer roles', 'org'),
    ('org.role.manage', 'Gestionar roles', 'org'),
    ('org.role.assign', 'Asignar roles', 'org'),
    ('org.app.read', 'Leer aplicaciones', 'org'),
    ('org.app.manage', 'Gestionar aplicaciones', 'org'),
    ('org.client.manage', 'Gestionar clientes OAuth', 'org'),
    ('org.session.read', 'Leer sesiones', 'org'),
    ('org.session.revoke', 'Revocar sesiones', 'org'),
    ('org.audit.read', 'Leer la auditoría de la organización', 'org'),
    ('org.invitation.manage', 'Gestionar invitaciones', 'org');

-- Platform system roles.
INSERT INTO roles (id, organization_id, key, name, description, is_system) VALUES
    (gen_random_uuid(), NULL, 'platform_admin', 'Platform administrator',
     'Acceso completo a la plataforma', true),
    (gen_random_uuid(), NULL, 'platform_auditor', 'Platform auditor',
     'Lectura de la auditoría de plataforma', true);

INSERT INTO role_permissions (role_id, permission_key)
SELECT r.id, p.key
  FROM roles r
  JOIN permissions p ON p.category = 'platform'
 WHERE r.organization_id IS NULL AND r.key = 'platform_admin';

INSERT INTO role_permissions (role_id, permission_key)
SELECT r.id, p.key
  FROM roles r
  JOIN permissions p ON p.key = 'platform.audit.read'
 WHERE r.organization_id IS NULL AND r.key = 'platform_auditor';

-- Organization system roles for organizations that already exist.
CREATE FUNCTION seed_organization_roles_for(organization uuid) RETURNS void AS $$
BEGIN
    INSERT INTO roles (id, organization_id, key, name, description, is_system) VALUES
        (gen_random_uuid(), organization, 'owner', 'Owner',
         'Control total de la organización', true),
        (gen_random_uuid(), organization, 'admin', 'Administrator',
         'Gestión diaria de miembros, grupos y aplicaciones', true),
        (gen_random_uuid(), organization, 'member', 'Member',
         'Acceso de lectura y gestión de sus propias sesiones', true);

    INSERT INTO role_permissions (role_id, permission_key)
    SELECT r.id, p.key
      FROM roles r
      JOIN permissions p ON p.category = 'org'
     WHERE r.organization_id = organization AND r.key = 'owner';

    INSERT INTO role_permissions (role_id, permission_key)
    SELECT r.id, p.key
      FROM roles r
      JOIN permissions p ON p.category = 'org'
     WHERE r.organization_id = organization AND r.key = 'admin'
       AND p.key IN (
           'org.settings.read', 'org.settings.update',
           'org.member.read', 'org.member.invite', 'org.member.update',
           'org.member.remove',
           'org.group.read', 'org.group.manage',
           'org.role.read', 'org.role.assign',
           'org.app.read', 'org.app.manage', 'org.client.manage',
           'org.session.read', 'org.session.revoke',
           'org.audit.read', 'org.invitation.manage'
       );

    INSERT INTO role_permissions (role_id, permission_key)
    SELECT r.id, p.key
      FROM roles r
      JOIN permissions p ON p.category = 'org'
     WHERE r.organization_id = organization AND r.key = 'member'
       AND p.key IN (
           'org.settings.read', 'org.member.read', 'org.group.read',
           'org.role.read', 'org.app.read'
       );
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION organizations_seed_roles_trigger() RETURNS trigger AS $$
BEGIN
    PERFORM seed_organization_roles_for(NEW.id);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER organizations_seed_roles
    AFTER INSERT ON organizations
    FOR EACH ROW EXECUTE FUNCTION organizations_seed_roles_trigger();

-- Backfill existing organizations (the trigger only covers new rows).
SELECT seed_organization_roles_for(id) FROM organizations;
