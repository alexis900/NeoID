import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Checkbox,
  Dialog,
  EmptyState,
  LoadingState,
  PageHeader,
  Stack,
  Table,
  TextField,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient, Member, Permission, Role } from '../api/types.js';

/** Role catalog and member assignments. */
export function roleAssignmentDiff(
  original: Role[],
  pending: Role[],
  catalog: Role[],
): { grant: string[]; revoke: string[] } {
  const before = new Set(original.map((role) => role.id));
  const after = new Set(pending.map((role) => role.id));
  const existing = new Set(catalog.map((role) => role.id));
  return {
    grant: [...after].filter((id) => existing.has(id) && !before.has(id)),
    revoke: [...before].filter((id) => !after.has(id)),
  };
}

export function RolesSection({
  client,
  organizationId,
  permissions,
  members,
}: {
  client: ApiClient;
  organizationId: string;
  permissions: string[];
  members: Member[];
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [roles, setRoles] = useState<Role[] | null>(null);
  const [catalog, setCatalog] = useState<Permission[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Role | 'new' | null>(null);
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [pending, setPending] = useState(false);
  const [assigning, setAssigning] = useState<Member | null>(null);
  const [assigned, setAssigned] = useState<Role[]>([]);
  const [originalAssigned, setOriginalAssigned] = useState<Role[]>([]);

  const canManage = permissions.includes('org.role.manage');
  const canAssign = permissions.includes('org.role.assign');

  useEffect(() => {
    let active = true;
    Promise.all([client.listRoles(organizationId), client.listPermissions()])
      .then(([roleList, permissionList]) => {
        if (!active) return;
        setRoles(roleList);
        setCatalog(permissionList);
      })
      .catch(() => active && setError(t('No se pudieron cargar los roles')));
    return () => {
      active = false;
    };
  }, [client, organizationId, t]);

  function startNew() {
    setEditing('new');
    setKey('');
    setName('');
    setDescription('');
    setSelected([]);
  }

  function startEdit(role: Role) {
    setEditing(role);
    setKey(role.key);
    setName(role.name);
    setDescription(role.description);
    setSelected(role.permissions);
  }

  async function save() {
    setPending(true);
    setError(null);
    try {
      if (editing === 'new') {
        await client.createRole(organizationId, { key, name, description, permissions: selected });
      } else if (editing) {
        await client.updateRole(organizationId, editing.id, {
          name,
          description,
          permissions: selected,
        });
      }
      setRoles(await client.listRoles(organizationId));
      setEditing(null);
      notify({ title: t('Rol guardado'), tone: 'success' });
    } catch {
      setError(t('No se pudo guardar el rol'));
    } finally {
      setPending(false);
    }
  }

  async function remove(role: Role) {
    try {
      await client.deleteRole(organizationId, role.id);
      setRoles(await client.listRoles(organizationId));
      notify({ title: t('Rol eliminado'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo eliminar el rol'), tone: 'error' });
    }
  }

  async function openAssign(member: Member) {
    setAssigning(member);
    try {
      const current = await client.membershipRoles(organizationId, member.membershipId);
      setAssigned(current);
      setOriginalAssigned(current);
    } catch {
      setAssigned([]);
      setOriginalAssigned([]);
    }
  }

  async function saveAssignment() {
    if (!assigning) return;
    setPending(true);
    try {
      const { grant, revoke } = roleAssignmentDiff(originalAssigned, assigned, roles ?? []);
      for (const roleId of grant) {
        await client.assignRole(organizationId, assigning.membershipId, roleId);
      }
      for (const roleId of revoke) {
        await client.unassignRole(organizationId, assigning.membershipId, roleId);
      }
      setAssigned(await client.membershipRoles(organizationId, assigning.membershipId));
      setAssigning(null);
      notify({ title: t('Roles actualizados'), tone: 'success' });
    } catch {
      setError(t('No se pudieron actualizar los roles del miembro'));
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<Role>[] = [
    { key: 'name', header: t('Nombre') },
    { key: 'key', header: t('Clave') },
    {
      key: 'permissions',
      header: t('Permisos'),
      render: (role) => `${role.permissions.length}`,
    },
    {
      key: 'isSystem',
      header: t('Tipo'),
      render: (role) => (
        <Badge tone={role.isSystem ? 'neutral' : 'accent'}>
          {t(role.isSystem ? 'Sistema' : 'Personalizado')}
        </Badge>
      ),
    },
    {
      key: 'actions',
      header: t('Acciones'),
      render: (role) => (
        <Stack gap={2} direction="row">
          {canManage && !role.isSystem ? (
            <Button size="sm" variant="tertiary" onClick={() => startEdit(role)}>
              {t('Editar')}
            </Button>
          ) : null}
          {canManage && !role.isSystem ? (
            <Button size="sm" variant="danger" onClick={() => void remove(role)}>
              {t('Eliminar')}
            </Button>
          ) : null}
        </Stack>
      ),
    },
  ];

  const assignable = catalog.filter((permission) => permission.category !== 'platform');
  const categories = [...new Set(assignable.map((permission) => permission.category))];

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Roles')}
        description={t('Permisos efectivos por rol y asignación a miembros.')}
        actions={
          canManage ? <Button onClick={startNew}>{t('Nuevo rol')}</Button> : undefined
        }
      />
      {error ? (
        <Alert tone="error" title={t('Error')}>
          {error}
        </Alert>
      ) : null}
      {roles === null ? (
        <LoadingState label={t('Cargando roles')} />
      ) : roles.length === 0 ? (
        <EmptyState title={t('Sin roles')} description={t('Crea el primer rol de la organización.')} />
      ) : (
        <Table rows={roles} columns={columns} getRowId={(role) => role.id} caption={t('Roles')} />
      )}

      {canAssign ? (
        <Stack gap={3}>
          <h2>{t('Asignar roles a miembros')}</h2>
          {members.length === 0 ? (
            <p>{t('No hay miembros para asignar.')}</p>
          ) : (
            <Table
              rows={members}
              columns={[
                { key: 'displayName', header: t('Nombre') },
                { key: 'email', header: t('Correo') },
                {
                  key: 'roles',
                  header: t('Acciones'),
                  render: (member) => (
                    <Button size="sm" variant="tertiary" onClick={() => void openAssign(member)}>
                      {t('Roles')}
                    </Button>
                  ),
                },
              ]}
              getRowId={(member) => member.membershipId}
              caption={t('Miembros')}
            />
          )}
        </Stack>
      ) : null}

      <Dialog
        open={editing !== null}
        title={editing === 'new' ? t('Nuevo rol') : t('Editar rol')}
        closeLabel={t('Cerrar')}
        onClose={() => setEditing(null)}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
              {t('Guardar')}
            </Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Clave')}
            value={key}
            disabled={editing !== 'new'}
            onChange={(event) => setKey(event.currentTarget.value)}
          />
          <TextField
            label={t('Nombre')}
            value={name}
            onChange={(event) => setName(event.currentTarget.value)}
          />
          <TextField
            label={t('Descripción')}
            value={description}
            onChange={(event) => setDescription(event.currentTarget.value)}
          />
          {categories.map((category) => (
            <Stack gap={2} key={category}>
              <h3>{category}</h3>
              {assignable
                .filter((permission) => permission.category === category)
                .map((permission) => (
                  <Checkbox
                    key={permission.key}
                    label={`${permission.key} · ${permission.description}`}
                    checked={selected.includes(permission.key)}
                    onChange={(event) => {
                      const checked = event.currentTarget.checked;
                      setSelected((current) =>
                        checked
                          ? [...current, permission.key]
                          : current.filter((item) => item !== permission.key),
                      );
                    }}
                  />
                ))}
            </Stack>
          ))}
        </Stack>
      </Dialog>

      <Dialog
        open={assigning !== null}
        title={`${t('Roles de')} ${assigning?.displayName ?? ''}`}
        closeLabel={t('Cerrar')}
        onClose={() => setAssigning(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setAssigning(null)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Guardando')} onClick={saveAssignment}>
              {t('Guardar')}
            </Button>
          </>
        }
      >
        <Stack gap={2}>
          {(roles ?? []).map((role) => (
            <Checkbox
              key={role.id}
              label={`${role.name} (${role.key})`}
              checked={assigned.some((item) => item.id === role.id)}
              onChange={(event) => {
                const checked = event.currentTarget.checked;
                setAssigned((current) =>
                  checked
                    ? [...current, role]
                    : current.filter((item) => item.id !== role.id),
                );
              }}
            />
          ))}
        </Stack>
      </Dialog>
    </Stack>
  );
}
