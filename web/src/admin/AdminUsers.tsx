import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Checkbox,
  DescriptionList,
  Dialog,
  IconButton,
  PageHeader,
  SelectField,
  Stack,
  Table,
  TextField,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { LOCALES as UI_LOCALES, useI18n } from '../i18n.js';
import { MoreIcon } from '../icons.js';
import type { AdminUser, ApiClient, OrganizationOption } from '../api/types.js';

export function AdminUsers({
  client,
  currentIdentityId,
  runStepUp,
}: {
  client: ApiClient;
  currentIdentityId: string;
  runStepUp: (action: () => Promise<void>) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [organizations, setOrganizations] = useState<OrganizationOption[]>([]);
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [moving, setMoving] = useState<AdminUser | null>(null);
  const [details, setDetails] = useState<AdminUser | null>(null);
  const [editing, setEditing] = useState<AdminUser | null>(null);
  const [editName, setEditName] = useState('');
  const [editLocale, setEditLocale] = useState('es');
  const [editIsAdmin, setEditIsAdmin] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newLocale, setNewLocale] = useState('es');
  const [newIsAdmin, setNewIsAdmin] = useState(false);
  const [target, setTarget] = useState('');
  const [pending, setPending] = useState(false);

  async function load(term = search): Promise<AdminUser[]> {
    try {
      const [userList, organizationList] = await Promise.all([
        client.listAdminUsers(term),
        client.listAdminOrganizations(),
      ]);
      setUsers(userList);
      setOrganizations(organizationList);
      setError(null);
      return userList;
    } catch {
      setError(t('No se pudieron cargar los usuarios'));
      return [];
    }
  }

  useEffect(() => {
    void load('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  function changeStatus(user: AdminUser, status: AdminUser['status']) {
    void runStepUp(async () => {
      try {
        await client.setUserStatus(user.id, status);
        const list = await load();
        setDetails((current) =>
          current ? (list.find((item) => item.id === current.id) ?? null) : null,
        );
        notify({ title: t('Estado actualizado'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo cambiar el estado'), tone: 'error' });
      }
    });
  }

  function remove(user: AdminUser) {
    void runStepUp(async () => {
      try {
        await client.removeUser(user.id);
        setDetails(null);
        setMoving(null);
        setEditing(null);
        await load();
        notify({ title: t('Usuario eliminado'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo eliminar'), tone: 'error' });
      }
    });
  }

  function resetMfa(user: AdminUser) {
    void runStepUp(async () => {
      try {
        await client.resetUserMfa(user.id);
        const list = await load();
        setDetails((current) =>
          current ? (list.find((item) => item.id === current.id) ?? null) : null,
        );
        notify({ title: t('Segundo factor restablecido'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo restablecer el segundo factor'), tone: 'error' });
      }
    });
  }

  function saveProfile() {
    const current = editing;
    if (!current) return;
    void runStepUp(async () => {
      try {
        await client.updateUserProfile(current.id, editName.trim(), editLocale.trim());
        if (editIsAdmin !== current.isAdmin) {
          await client.setUserAdmin(current.id, editIsAdmin);
        }
        setEditing(null);
        const list = await load();
        setDetails((selected) =>
          selected ? (list.find((item) => item.id === selected.id) ?? null) : null,
        );
        notify({ title: t('Usuario actualizado'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('No se pudo actualizar'),
          description: cause instanceof Error ? t(cause.message) : t('Revisa los valores'),
          tone: 'error',
        });
      }
    });
  }

  function startEditing(user: AdminUser) {
    setEditName(user.displayName);
    setEditLocale(user.locale.startsWith('en') ? 'en' : 'es');
    setEditIsAdmin(user.isAdmin);
    setEditing(user);
  }

  function createUser() {
    void runStepUp(async () => {
      try {
        await client.createAdminUser({
          email: newEmail.trim(),
          displayName: newName.trim(),
          locale: newLocale.trim(),
          password: newPassword,
          isAdmin: newIsAdmin,
        });
        setCreating(false);
        setNewName('');
        setNewEmail('');
        setNewPassword('');
        setNewIsAdmin(false);
        await load();
        notify({ title: t('Usuario creado'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('No se pudo crear'),
          description: cause instanceof Error ? t(cause.message) : t('Revisa los datos'),
          tone: 'error',
        });
      }
    });
  }

  function move() {
    const current = moving;
    if (!current) return;
    const from = current.memberships[0]?.organizationId;
    if (!from || !target) return;
    void runStepUp(async () => {
      setPending(true);
      try {
        await client.moveUser(current.id, from, target);
        setMoving(null);
        setTarget('');
        const list = await load();
        setDetails((selected) =>
          selected ? (list.find((item) => item.id === selected.id) ?? null) : null,
        );
        notify({ title: t('Usuario movido'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo mover'), tone: 'error' });
      } finally {
        setPending(false);
      }
    });
  }

  const columns: TableColumn<AdminUser>[] = [
    {
      key: 'displayName',
      header: t('Nombre'),
      render: (user) => (
        <>
          {user.displayName || '—'}
          {user.id === currentIdentityId ? ` · ${t('(tú)')}` : ''}
          {user.isAdmin ? ` · ${t('Admin')}` : ''}
        </>
      ),
    },
    {
      key: 'email',
      header: t('Correo'),
      render: (user) => (
        <>
          {user.email || '—'}
          {user.emailVerified ? ' ✓' : ''}
        </>
      ),
    },
    {
      key: 'status',
      header: t('Estado'),
      render: (user) => (
        <Badge tone={user.status === 'active' ? 'success' : user.status === 'suspended' ? 'warning' : 'danger'}>
          {t(user.status === 'active' ? 'Activo' : user.status === 'suspended' ? 'Suspendido' : 'Eliminado')}
        </Badge>
      ),
    },
    {
      key: 'mfaEnabled',
      header: t('Segundo factor'),
      render: (user) => (
        <Badge tone={user.mfaEnabled ? 'success' : 'neutral'}>
          {t(user.mfaEnabled ? 'Configurado' : 'No configurado')}
        </Badge>
      ),
    },
    { key: 'locale', header: t('Idioma') },
    { key: 'createdAt', header: t('Alta') },
    {
      key: 'memberships',
      header: t('Organizaciones'),
      render: (user) => user.memberships.map((membership) => membership.organizationName).join(', ') || '—',
    },
    {
      key: 'actions',
      header: t('Acciones'),
      render: (user) => (
        <IconButton
          label={`${t('Propiedades de')} ${user.displayName}`}
          variant="tertiary"
          size="sm"
          onClick={() => setDetails(user)}
        >
          <MoreIcon />
        </IconButton>
      ),
    },
  ];

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Usuarios')}
        description={t('Ciclo de vida y pertenencia a organizaciones.')}
        actions={<Button onClick={() => setCreating(true)}>{t('Nuevo usuario')}</Button>}
      />
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <div className="neo-search">
          <TextField
            label={t('Buscar')}
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          <Button type="submit">{t('Buscar')}</Button>
        </div>
      </form>
      {error ? <Alert tone="error" title={t('Error')}>{error}</Alert> : null}
      <Table rows={users} columns={columns} getRowId={(user) => user.id} caption={t('Usuarios')} />
      <Dialog
        open={creating}
        title={t('Nuevo usuario')}
        closeLabel={t('Cerrar')}
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              {t('Cancelar')}
            </Button>
            <Button onClick={createUser}>{t('Crear')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Nombre')}
            value={newName}
            onChange={(event) => setNewName(event.currentTarget.value)}
          />
          <TextField
            label={t('Correo electrónico')}
            type="email"
            required
            value={newEmail}
            onChange={(event) => setNewEmail(event.currentTarget.value)}
          />
          <TextField
            label={t('Contraseña inicial')}
            type="password"
            required
            hint={t('Mínimo 12 caracteres; no puede contener el correo ni el nombre.')}
            value={newPassword}
            onChange={(event) => setNewPassword(event.currentTarget.value)}
          />
          <SelectField
            label={t('Idioma')}
            value={newLocale}
            onChange={(event) => setNewLocale(event.currentTarget.value)}
          >
            {UI_LOCALES.map((locale) => (
              <option key={locale.value} value={locale.value}>
                {locale.label}
              </option>
            ))}
          </SelectField>
          <Checkbox
            label={t('Administrador de plataforma')}
            checked={newIsAdmin}
            onChange={(event) => setNewIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={details !== null}
        title={`${t('Propiedades de')} ${details?.displayName ?? ''}`}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setDetails(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDetails(null)}>
              {t('Cerrar')}
            </Button>
            <Button onClick={() => details && startEditing(details)}>{t('Editar')}</Button>
          </>
        }
      >
        {details ? (
          <Stack gap={4}>
            <DescriptionList
              items={[
                { term: t('Identidad'), description: details.id },
                { term: t('Nombre'), description: details.displayName || '—' },
                { term: t('Correo'), description: details.email || '—' },
                {
                  term: t('Correo normalizado'),
                  description: details.emailNormalized || '—',
                },
                {
                  term: t('Correo verificado'),
                  description: details.emailVerified ? t('Sí') : t('No'),
                },
                {
                  term: t('Estado'),
                  description:
                    t(
                      details.status === 'active'
                        ? 'Activo'
                        : details.status === 'suspended'
                          ? 'Suspendido'
                          : 'Eliminado',
                    ),
                },
                { term: t('Idioma'), description: details.locale },
                { term: t('Tema'), description: details.theme },
                {
                  term: t('Contraseña'),
                  description: details.hasPassword ? t('Configurada') : t('Sin contraseña'),
                },
                {
                  term: t('Segundo factor'),
                  description: details.mfaEnabled ? t('Configurado') : t('No configurado'),
                },
                { term: t('Alta'), description: details.createdAt },
                { term: t('Última actualización'), description: details.updatedAt },
                {
                  term: t('Desactivado'),
                  description: details.deactivatedAt ?? '—',
                },
                {
                  term: t('Organizaciones'),
                  description:
                    details.memberships
                      .map(
                        (membership) =>
                          `${membership.organizationName} · ${t(membership.status === 'active' ? 'Activo' : membership.status === 'suspended' ? 'Suspendido' : 'Eliminado')} · ${t('alta')} ${membership.createdAt}${membership.joinedAt ? ` · ${t('ingreso')} ${membership.joinedAt}` : ''}`,
                      )
                      .join(', ') || '—',
                },
              ]}
            />
            <Stack gap={2} direction="row">
              <Button size="sm" variant="secondary" onClick={() => changeStatus(details, 'active')}>
                {t('Habilitar')}
              </Button>
              <Button
                size="sm"
                variant="tertiary"
                disabled={details.id === currentIdentityId}
                onClick={() => changeStatus(details, 'suspended')}
              >
                {t('Deshabilitar')}
              </Button>
              <Button size="sm" variant="tertiary" onClick={() => setMoving(details)}>
                {t('Mover')}
              </Button>
              <Button
                size="sm"
                variant="tertiary"
                disabled={!details.mfaEnabled || details.id === currentIdentityId}
                onClick={() => resetMfa(details)}
              >
                {t('Restablecer segundo factor')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={details.id === currentIdentityId}
                onClick={() => remove(details)}
              >
                {t('Eliminar')}
              </Button>
            </Stack>
          </Stack>
        ) : null}
      </Dialog>

      <Dialog
        open={editing !== null}
        title={`${t('Editar')} ${editing?.displayName ?? ''}`}
        closeLabel={t('Cerrar')}
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)}>
              {t('Cancelar')}
            </Button>
            <Button onClick={saveProfile}>{t('Guardar')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Nombre')}
            value={editName}
            maxLength={200}
            onChange={(event) => setEditName(event.currentTarget.value)}
          />
          <SelectField
            label={t('Idioma')}
            value={editLocale}
            onChange={(event) => setEditLocale(event.currentTarget.value)}
          >
            {UI_LOCALES.map((locale) => (
              <option key={locale.value} value={locale.value}>
                {locale.label}
              </option>
            ))}
          </SelectField>
          <Checkbox
            label={t('Administrador de plataforma')}
            checked={editIsAdmin}
            disabled={editing?.id === currentIdentityId}
            onChange={(event) => setEditIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={moving !== null}
        title={`${t('Mover a')} ${moving?.displayName ?? ''}`}
        closeLabel={t('Cerrar')}
        onClose={() => setMoving(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setMoving(null)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Moviendo')} onClick={move}>
              {t('Mover')}
            </Button>
          </>
        }
      >
        <SelectField
          label={t('Organización destino')}
          value={target}
          onChange={(event) => setTarget(event.currentTarget.value)}
        >
          <option value="">{t('Selecciona…')}</option>
          {organizations
            .filter(
              (organization) =>
                organization.id !== moving?.memberships[0]?.organizationId,
            )
            .map((organization) => (
              <option key={organization.id} value={organization.id}>
                {organization.name}
              </option>
            ))}
        </SelectField>
      </Dialog>
    </Stack>
  );
}
