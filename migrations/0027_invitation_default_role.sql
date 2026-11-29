-- Enforce the organization default role and allow invitations to carry a role.

ALTER TABLE organizations
    ADD CONSTRAINT organizations_default_role_fk
    FOREIGN KEY (default_role_id) REFERENCES roles (id) ON DELETE SET NULL;

CREATE FUNCTION organizations_default_role_same_org() RETURNS trigger AS $$
BEGIN
    IF NEW.default_role_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM roles
         WHERE id = NEW.default_role_id AND organization_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'default_role_id must belong to the organization';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER organizations_default_role_same_org_trigger
    BEFORE INSERT OR UPDATE OF default_role_id ON organizations
    FOR EACH ROW EXECUTE FUNCTION organizations_default_role_same_org();

ALTER TABLE organization_invitations
    ADD COLUMN role_id uuid REFERENCES roles (id) ON DELETE SET NULL;
