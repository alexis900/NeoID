import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Checkbox,
  Dialog,
  EmptyState,
  LoadingState,
  PageHeader,
  SelectField,
  Stack,
  Table,
  TextField,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient, Group, GroupMember, Member, Role } from '../api/types.js';

/** Groups, their members and their roles. */
export function GroupsSection({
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
  const [groups, setGroups] = useState<Group[] | null>(null);
  const [roles, setRoles] = useState<Role[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Group | 'new' | null>(null);
  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [detail, setDetail] = useState<Group | null>(null);
  const [groupMembers, setGroupMembers] = useState<GroupMember[]>([]);
  const [groupRoles, setGroupRoles] = useState<Role[]>([]);
  const [selectedMember, setSelectedMember] = useState('');
  const [pending, setPending] = useState(false);

  const canManage = permissions.includes('org.group.manage');
  const canAssign = permissions.includes('org.role.assign');

  useEffect(() => {
    let active = true;
    Promise.all([client.listGroups(organizationId), client.listRoles(organizationId)])
      .then(([groupList, roleList]) => {
        if (!active) return;
        setGroups(groupList);
        setRoles(roleList);
      })
      .catch(() => active && setError(t('No se pudieron cargar los grupos')));
    return () => {
      active = false;
    };
  }, [client, organizationId, t]);

  function startNew() {
    setEditing('new');
    setSlug('');
    setName('');
    setDescription('');
  }

  function startEdit(group: Group) {
    setEditing(group);
    setSlug(group.slug);
    setName(group.name);
    setDescription(group.description);
  }

  async function save() {
    setPending(true);
    setError(null);
    try {
      if (editing === 'new') {
        await client.createGroup(organizationId, { slug, name, description });
      } else if (editing) {
        await client.updateGroup(organizationId, editing.id, { name, description });
      }
      setGroups(await client.listGroups(organizationId));
      setEditing(null);
      notify({ title: t('Grupo guardado'), tone: 'success' });
    } catch {
      setError(t('No se pudo guardar el grupo'));
    } finally {
      setPending(false);
    }
  }

  async function remove(group: Group) {
    try {
      await client.deleteGroup(organizationId, group.id);
      setGroups(await client.listGroups(organizationId));
      setDetail(null);
      notify({ title: t('Grupo eliminado'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo eliminar el grupo'), tone: 'error' });
    }
  }

  async function openDetail(group: Group) {
    setDetail(group);
    setSelectedMember('');
    try {
      const [memberList, roleList] = await Promise.all([
        client.groupMembers(organizationId, group.id),
        client.groupRoles(organizationId, group.id),
      ]);
      setGroupMembers(memberList);
      setGroupRoles(roleList);
    } catch {
      setError(t('No se pudo cargar el grupo'));
    }
  }

  async function addMember() {
    if (!detail || selectedMember === '') return;
    try {
      await client.addGroupMember(organizationId, detail.id, selectedMember);
      setGroupMembers(await client.groupMembers(organizationId, detail.id));
      setSelectedMember('');
      setGroups(await client.listGroups(organizationId));
    } catch {
      setError(t('No se pudo añadir el miembro'));
    }
  }

  async function removeMember(member: GroupMember) {
    if (!detail) return;
    try {
      await client.removeGroupMember(organizationId, detail.id, member.membershipId);
      setGroupMembers(await client.groupMembers(organizationId, detail.id));
      setGroups(await client.listGroups(organizationId));
    } catch {
      setError(t('No se pudo quitar el miembro'));
    }
  }

  async function toggleRole(role: Role, checked: boolean) {
    if (!detail) return;
    try {
      if (checked) {
        await client.assignGroupRole(organizationId, detail.id, role.id);
      } else {
        await client.unassignGroupRole(organizationId, detail.id, role.id);
      }
      setGroupRoles(await client.groupRoles(organizationId, detail.id));
    } catch {
      setError(t('No se pudo actualizar el rol del grupo'));
    }
  }

  const columns: TableColumn<Group>[] = [
    { key: 'name', header: t('Nombre') },
    { key: 'slug', header: t('Slug') },
    { key: 'memberCount', header: t('Miembros') },
    {
      key: 'actions',
      header: t('Acciones'),
      render: (group) => (
        <Stack gap={2} direction="row">
          <Button size="sm" variant="tertiary" onClick={() => void openDetail(group)}>
            {t('Detalles')}
          </Button>
          {canManage ? (
            <Button size="sm" variant="tertiary" onClick={() => startEdit(group)}>
              {t('Editar')}
            </Button>
          ) : null}
          {canManage ? (
            <Button size="sm" variant="danger" onClick={() => void remove(group)}>
              {t('Eliminar')}
            </Button>
          ) : null}
        </Stack>
      ),
    },
  ];

  const availableMembers = members.filter(
    (member) => !groupMembers.some((item) => item.membershipId === member.membershipId),
  );

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Grupos')}
        description={t('Agrupa miembros y concédeles roles de forma conjunta.')}
        actions={canManage ? <Button onClick={startNew}>{t('Nuevo grupo')}</Button> : undefined}
      />
      {error ? (
        <Alert tone="error" title={t('Error')}>
          {error}
        </Alert>
      ) : null}
      {groups === null ? (
        <LoadingState label={t('Cargando grupos')} />
      ) : groups.length === 0 ? (
        <EmptyState
          title={t('Sin grupos')}
          description={t('Crea el primer grupo de la organización.')}
        />
      ) : (
        <Table
          rows={groups}
          columns={columns}
          getRowId={(group) => group.id}
          caption={t('Grupos')}
        />
      )}

      <Dialog
        open={editing !== null}
        title={editing === 'new' ? t('Nuevo grupo') : t('Editar grupo')}
        closeLabel={t('Cerrar')}
        onClose={() => setEditing(null)}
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
            label={t('Slug')}
            value={slug}
            disabled={editing !== 'new'}
            onChange={(event) => setSlug(event.currentTarget.value)}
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
        </Stack>
      </Dialog>

      <Dialog
        open={detail !== null}
        title={detail?.name ?? t('Grupo')}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setDetail(null)}
      >
        <Stack gap={4}>
          <h3>{t('Miembros del grupo')}</h3>
          {groupMembers.length === 0 ? <p>{t('Sin miembros.')}</p> : null}
          {groupMembers.map((member) => (
            <Stack key={member.membershipId} gap={2} direction="row">
              <span>
                {member.displayName} · {member.email}
              </span>
              {canManage ? (
                <Button size="sm" variant="tertiary" onClick={() => void removeMember(member)}>
                  {t('Quitar')}
                </Button>
              ) : null}
            </Stack>
          ))}
          {canManage && availableMembers.length > 0 ? (
            <Stack gap={2} direction="row">
              <SelectField
                label={t('Añadir miembro')}
                value={selectedMember}
                onChange={(event) => setSelectedMember(event.currentTarget.value)}
              >
                <option value="">{t('Selecciona…')}</option>
                {availableMembers.map((member) => (
                  <option key={member.membershipId} value={member.membershipId}>
                    {member.displayName}
                  </option>
                ))}
              </SelectField>
              <Button variant="secondary" onClick={addMember}>
                {t('Añadir')}
              </Button>
            </Stack>
          ) : null}

          <h3>{t('Roles del grupo')}</h3>
          {roles.map((role) => (
            <Checkbox
              key={role.id}
              label={`${role.name} (${role.key})`}
              disabled={!canAssign}
              checked={groupRoles.some((item) => item.id === role.id)}
              onChange={(event) => void toggleRole(role, event.currentTarget.checked)}
            />
          ))}
        </Stack>
      </Dialog>
    </Stack>
  );
}
