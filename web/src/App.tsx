import { useEffect, useState } from 'react';
import {
  Alert,
  AppShell,
  Badge,
  Button,
  Card,
  Checkbox,
  DescriptionList,
  Dialog,
  EmptyState,
  Header,
  IconButton,
  LoadingState,
  Menu,
  MenuItem,
  PageHeader,
  SelectField,
  Sidebar,
  SidebarGroup,
  SidebarItem,
  SkipLink,
  Stack,
  Table,
  TextField,
  ToastProvider,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { Brand } from './Brand.js';
import { MoonIcon, MoreIcon, SettingsIcon, SunIcon, UsersIcon } from './icons.js';
import type {
  AdminUser,
  ApiClient,
  AuthSession,
  Branding,
  Invitation,
  Member,
  MemberStatus,
  Organization,
  OrganizationOption,
} from './api/types.js';

const statusTone: Record<MemberStatus, 'success' | 'warning' | 'danger'> = {
  active: 'success',
  invited: 'warning',
  suspended: 'danger',
};

const LOCALES = [
  { value: 'es', label: 'Español (es)' },
  { value: 'en', label: 'English (en)' },
  { value: 'en-GB', label: 'English, UK (en-GB)' },
  { value: 'ca', label: 'Català (ca)' },
  { value: 'gl', label: 'Galego (gl)' },
  { value: 'eu', label: 'Euskara (eu)' },
  { value: 'fr', label: 'Français (fr)' },
  { value: 'de', label: 'Deutsch (de)' },
  { value: 'pt', label: 'Português (pt)' },
  { value: 'it', label: 'Italiano (it)' },
];

const statusLabel: Record<MemberStatus, string> = {
  active: 'Activo',
  invited: 'Invitado',
  suspended: 'Suspendido',
};

const columns: TableColumn<Member>[] = [
  { key: 'name', header: 'Nombre' },
  { key: 'email', header: 'Correo' },
  { key: 'status', header: 'Estado', render: (member) => (
      <Badge tone={statusTone[member.status]}>{statusLabel[member.status]}</Badge>
    ) },
];

export function InvitationsSection({
  invitations,
  onRevoke,
}: {
  invitations: Invitation[] | null;
  onRevoke: (invitation: Invitation) => void;
}) {
  if (invitations === null) return <LoadingState label="Cargando invitaciones" />;
  if (invitations.length === 0) {
    return <p>No hay invitaciones pendientes.</p>;
  }
  const columns: TableColumn<Invitation>[] = [
    { key: 'email', header: 'Correo' },
    {
      key: 'actions',
      header: 'Acciones',
      render: (invitation) => (
        <Button variant="tertiary" size="sm" onClick={() => onRevoke(invitation)}>
          Revocar
        </Button>
      ),
    },
  ];
  return (
    <Table
      rows={invitations}
      columns={columns}
      getRowId={(invitation) => invitation.id}
      caption="Invitaciones pendientes"
    />
  );
}

export function MembersSection({
  members,
  error,
  loading,
}: {
  members: Member[] | null;
  error: string | null;
  loading: boolean;
}) {
  if (error) return <Alert tone="error" title="No se pudieron cargar los miembros">{error}</Alert>;
  if (loading || members === null) return <LoadingState label="Cargando miembros" />;
  if (members.length === 0) {
    return <EmptyState title="Sin miembros" description="Invita a la primera persona de esta organización." />;
  }
  return <Table rows={members} columns={columns} getRowId={(member) => member.id} caption="Miembros" />;
}

export function LoginScreen({
  client,
  branding,
  onAuthenticated,
  onTheme,
}: {
  client: ApiClient;
  branding: Branding;
  onAuthenticated: () => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
}) {
  const [mode, setMode] = useState<'login' | 'reset'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit() {
    setPending(true);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'login') {
        await client.login(email.trim(), password);
        onAuthenticated();
      } else if (token.trim() === '') {
        await client.requestPasswordReset(email.trim());
        setNotice('Si la cuenta existe, recibirás un enlace de recuperación.');
      } else {
        await client.confirmPasswordReset(token.trim(), password);
        setNotice('Contraseña actualizada. Ya puedes iniciar sesión.');
        setToken('');
        setMode('login');
      }
    } catch {
      setError('No se pudo completar la operación. Revisa los datos e inténtalo de nuevo.');
    } finally {
      setPending(false);
    }
  }

  const dark =
    typeof document !== 'undefined' &&
    document.documentElement.dataset.theme === 'dark';

  return (
    <main id="neo-main" className="neo-auth">
      <div className="neo-auth__theme">
        <IconButton
          label={dark ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro'}
          variant="tertiary"
          onClick={() => {
            const next =
              document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
            document.documentElement.dataset.theme = next;
            onTheme(next);
          }}
        >
          {dark ? <SunIcon /> : <MoonIcon />}
        </IconButton>
      </div>
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{mode === 'login' ? 'Iniciar sesión' : 'Recuperar cuenta'}</h1>
      <p>Accede a la consola de NeoID con tu cuenta.</p>
      {error ? <Alert tone="error" title="Error">{error}</Alert> : null}
      {notice ? <Alert tone="success" title="Hecho">{notice}</Alert> : null}
      <Stack gap={4}>
        <TextField
          label="Correo electrónico"
          type="email"
          required
          value={email}
          onChange={(event) => setEmail(event.currentTarget.value)}
        />
        {mode === 'reset' ? (
          <TextField
            label="Token de recuperación"
            hint="Déjalo vacío para solicitar uno nuevo."
            value={token}
            onChange={(event) => setToken(event.currentTarget.value)}
          />
        ) : null}
        <TextField
          label="Contraseña"
          type="password"
          required={mode === 'login' || token.trim() !== ''}
          value={password}
          onChange={(event) => setPassword(event.currentTarget.value)}
        />
        <Button loading={pending} loadingLabel="Enviando" onClick={submit}>
          {mode === 'login' ? 'Entrar' : 'Continuar'}
        </Button>
        <Button variant="tertiary" onClick={() => setMode(mode === 'login' ? 'reset' : 'login')}>
          {mode === 'login' ? 'He olvidado mi contraseña' : 'Volver al inicio de sesión'}
        </Button>
      </Stack>
    </main>
  );
}

function Gate({
  client,
  branding,
  onBranding,
  onTheme,
}: {
  client: ApiClient;
  branding: Branding;
  onBranding: (branding: Branding) => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
}) {
  const [session, setSession] = useState<AuthSession | null | undefined>(undefined);

  useEffect(() => {
    let active = true;
    client
      .currentSession()
      .then((result) => {
        if (!active) return;
        setSession(result);
        if (result) onTheme(result.theme);
      })
      .catch(() => active && setSession(null));
    return () => {
      active = false;
    };
  }, [client]);

  if (session === undefined) return <LoadingState label="Comprobando sesión" />;
  if (session === null) {
    return (
      <LoginScreen
        client={client}
        branding={branding}
        onTheme={onTheme}
        onAuthenticated={() => {
          client.currentSession().then(setSession).catch(() => setSession(null));
        }}
      />
    );
  }
  return (
    <Shell
      client={client}
      identityId={session.identityId}
      isAdmin={session.isAdmin}
      branding={branding}
      onBranding={onBranding}
      onTheme={onTheme}
    />
  );
}

function Shell({
  client,
  identityId,
  isAdmin,
  branding,
  onBranding,
  onTheme,
}: {
  client: ApiClient;
  identityId: string;
  isAdmin: boolean;
  branding: Branding;
  onBranding: (branding: Branding) => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
}) {
  const [view, setView] = useState<'members' | 'users' | 'settings'>('members');
  const { notify } = useToast();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [members, setMembers] = useState<Member[] | null>(null);
  const [invitations, setInvitations] = useState<Invitation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [email, setEmail] = useState('');
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let active = true;
    client
      .listOrganizations()
      .then((result) => {
        if (!active) return;
        setOrganizations(result);
        setOrganization(result[0] ?? null);
      })
      .catch(() => active && setError('No se pudieron cargar las organizaciones'));
    return () => {
      active = false;
    };
  }, [client]);

  useEffect(() => {
    if (!organization) return;
    let active = true;
    setMembers(null);
    setInvitations(null);
    setError(null);
    Promise.all([
      client.listMembers(organization.id),
      client.listInvitations(organization.id),
    ])
      .then(([memberList, invitationList]) => {
        if (!active) return;
        setMembers(memberList);
        setInvitations(invitationList);
      })
      .catch(() => active && setError('No se pudieron cargar los miembros'));
    return () => {
      active = false;
    };
  }, [client, organization]);

  async function revokeInvitation(invitation: Invitation) {
    if (!organization) return;
    try {
      await client.revoke(organization.id, invitation.id);
      setInvitations(await client.listInvitations(organization.id));
      notify({ title: 'Invitación revocada', tone: 'success' });
    } catch {
      notify({ title: 'No se pudo revocar', tone: 'error' });
    }
  }

  async function submitInvitation() {
    if (!organization) return;
    setPending(true);
    try {
      await client.invite(organization.id, email.trim());
      const [memberList, invitationList] = await Promise.all([
        client.listMembers(organization.id),
        client.listInvitations(organization.id),
      ]);
      setMembers(memberList);
      setInvitations(invitationList);
      setInviteOpen(false);
      setEmail('');
      notify({ title: 'Invitación enviada', tone: 'success' });
    } catch (cause) {
      notify({
        title: 'No se pudo invitar',
        description: cause instanceof Error ? cause.message : 'Inténtalo de nuevo',
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  const dark =
    typeof document !== 'undefined' &&
    document.documentElement.dataset.theme === 'dark';

  return (
    <>
      <SkipLink>Saltar al contenido</SkipLink>
      <AppShell
        openNavigationLabel="Abrir navegación"
        closeNavigationLabel="Cerrar navegación"
        header={
          <Header
            breadcrumb={<span>{branding.productName}</span>}
            actions={
              <IconButton
                label={dark ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro'}
                variant="tertiary"
                size="sm"
                onClick={() => {
                  const next =
                    document.documentElement.dataset.theme === 'dark'
                      ? 'light'
                      : 'dark';
                  document.documentElement.dataset.theme = next;
                  onTheme(next);
                  client.setTheme(next).catch(() => {});
                }}
              >
                {dark ? <SunIcon /> : <MoonIcon />}
              </IconButton>
            }
            user={
              <Menu label="AL" triggerLabel="Cuenta de usuario" align="end">
                <MenuItem
                  onSelect={() => {
                    const next =
                      document.documentElement.dataset.theme === 'dark'
                        ? 'light'
                        : 'dark';
                    document.documentElement.dataset.theme = next;
                    onTheme(next);
                    client.setTheme(next).catch(() => {});
                  }}
                >
                  Cambiar tema
                </MenuItem>
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('users')}>Usuarios</MenuItem>
                ) : null}
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('settings')}>Configuración</MenuItem>
                ) : null}
                <MenuItem
                  onSelect={() => {
                    client.logout().finally(() => window.location.reload());
                  }}
                >
                  Cerrar sesión
                </MenuItem>
              </Menu>
            }
          />
        }
        sidebar={
          <Sidebar label="Navegación principal">
            {isAdmin ? (
              <SidebarGroup label="Administración">
                <SidebarItem
                  active={view === 'users'}
                  icon={<UsersIcon size={18} />}
                  onClick={() => setView('users')}
                >
                  Usuarios
                </SidebarItem>
                <SidebarItem
                  active={view === 'settings'}
                  icon={<SettingsIcon size={18} />}
                  onClick={() => setView('settings')}
                >
                  Configuración
                </SidebarItem>
              </SidebarGroup>
            ) : null}
            <SidebarGroup label="Organizaciones">
              {organizations.map((item) => (
                <SidebarItem
                  key={item.id}
                  active={item.id === organization?.id}
                  onClick={() => setOrganization(item)}
                >
                  {item.name}
                </SidebarItem>
              ))}
            </SidebarGroup>
          </Sidebar>
        }
      >
        {view === 'users' ? (
          <AdminUsers client={client} currentIdentityId={identityId} />
        ) : view === 'settings' ? (
          <AdminSettings client={client} branding={branding} onSaved={onBranding} />
        ) : (
          <Stack gap={6}>
            <PageHeader
              title={organization?.name ?? 'Organización'}
              description="Miembros e invitaciones de la organización activa."
              actions={
                <Button onClick={() => setInviteOpen(true)} disabled={!organization}>
                  Invitar miembro
                </Button>
              }
            />
            <MembersSection members={members} error={error} loading={members === null && !error} />
            <Stack gap={3}>
              <h2>Invitaciones pendientes</h2>
              <InvitationsSection invitations={invitations} onRevoke={revokeInvitation} />
            </Stack>
          </Stack>
        )}
      </AppShell>

      <Dialog
        open={inviteOpen}
        title="Invitar miembro"
        closeLabel="Cerrar"
        onClose={() => setInviteOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setInviteOpen(false)}>
              Cancelar
            </Button>
            <Button loading={pending} loadingLabel="Enviando" onClick={submitInvitation}>
              Enviar invitación
            </Button>
          </>
        }
      >
        <TextField
          label="Correo electrónico"
          type="email"
          required
          value={email}
          onChange={(event) => setEmail(event.currentTarget.value)}
          hint="Recibirá un enlace para unirse a la organización."
        />
      </Dialog>
    </>
  );
}

function AdminUsers({
  client,
  currentIdentityId,
}: {
  client: ApiClient;
  currentIdentityId: string;
}) {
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
      setError('No se pudieron cargar los usuarios');
      return [];
    }
  }

  useEffect(() => {
    void load('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  async function changeStatus(user: AdminUser, status: AdminUser['status']) {
    try {
      await client.setUserStatus(user.id, status);
      const list = await load();
      setDetails((current) =>
        current ? (list.find((item) => item.id === current.id) ?? null) : null,
      );
      notify({ title: 'Estado actualizado', tone: 'success' });
    } catch {
      notify({ title: 'No se pudo cambiar el estado', tone: 'error' });
    }
  }

  async function remove(user: AdminUser) {
    try {
      await client.removeUser(user.id);
      setDetails(null);
      setMoving(null);
      setEditing(null);
      await load();
      notify({ title: 'Usuario eliminado', tone: 'success' });
    } catch {
      notify({ title: 'No se pudo eliminar', tone: 'error' });
    }
  }

  async function saveProfile() {
    if (!editing) return;
    try {
      await client.updateUserProfile(editing.id, editName.trim(), editLocale.trim());
      if (editIsAdmin !== editing.isAdmin) {
        await client.setUserAdmin(editing.id, editIsAdmin);
      }
      setEditing(null);
      const list = await load();
      setDetails((current) =>
        current ? (list.find((item) => item.id === current.id) ?? null) : null,
      );
      notify({ title: 'Usuario actualizado', tone: 'success' });
    } catch (cause) {
      notify({
        title: 'No se pudo actualizar',
        description: cause instanceof Error ? cause.message : 'Revisa los valores',
        tone: 'error',
      });
    }
  }

  function startEditing(user: AdminUser) {
    setEditName(user.displayName);
    setEditLocale(user.locale);
    setEditIsAdmin(user.isAdmin);
    setEditing(user);
  }

  async function createUser() {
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
      notify({ title: 'Usuario creado', tone: 'success' });
    } catch (cause) {
      notify({
        title: 'No se pudo crear',
        description: cause instanceof Error ? cause.message : 'Revisa los datos',
        tone: 'error',
      });
    }
  }

  async function move() {
    if (!moving) return;
    const from = moving.memberships[0]?.organizationId;
    if (!from || !target) return;
    setPending(true);
    try {
      await client.moveUser(moving.id, from, target);
      setMoving(null);
      setTarget('');
      const list = await load();
      setDetails((current) =>
        current ? (list.find((item) => item.id === current.id) ?? null) : null,
      );
      notify({ title: 'Usuario movido', tone: 'success' });
    } catch {
      notify({ title: 'No se pudo mover', tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<AdminUser>[] = [
    {
      key: 'displayName',
      header: 'Nombre',
      render: (user) => (
        <>
          {user.displayName || '—'}
          {user.id === currentIdentityId ? ' (tú)' : ''}
          {user.isAdmin ? ' · Admin' : ''}
        </>
      ),
    },
    {
      key: 'email',
      header: 'Correo',
      render: (user) => (
        <>
          {user.email || '—'}
          {user.emailVerified ? ' ✓' : ''}
        </>
      ),
    },
    {
      key: 'status',
      header: 'Estado',
      render: (user) => (
        <Badge tone={user.status === 'active' ? 'success' : user.status === 'suspended' ? 'warning' : 'danger'}>
          {user.status === 'active' ? 'Activo' : user.status === 'suspended' ? 'Suspendido' : 'Eliminado'}
        </Badge>
      ),
    },
    { key: 'locale', header: 'Idioma' },
    { key: 'createdAt', header: 'Alta' },
    {
      key: 'memberships',
      header: 'Organizaciones',
      render: (user) => user.memberships.map((membership) => membership.organizationName).join(', ') || '—',
    },
    {
      key: 'actions',
      header: 'Acciones',
      render: (user) => (
        <IconButton
          label={`Propiedades de ${user.displayName}`}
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
        title="Usuarios"
        description="Ciclo de vida y pertenencia a organizaciones."
        actions={<Button onClick={() => setCreating(true)}>Nuevo usuario</Button>}
      />
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <div className="neo-search">
          <TextField
            label="Buscar"
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          <Button type="submit">Buscar</Button>
        </div>
      </form>
      {error ? <Alert tone="error" title="Error">{error}</Alert> : null}
      <Table rows={users} columns={columns} getRowId={(user) => user.id} caption="Usuarios" />
      <Dialog
        open={creating}
        title="Nuevo usuario"
        closeLabel="Cerrar"
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              Cancelar
            </Button>
            <Button onClick={createUser}>Crear</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label="Nombre"
            value={newName}
            onChange={(event) => setNewName(event.currentTarget.value)}
          />
          <TextField
            label="Correo electrónico"
            type="email"
            required
            value={newEmail}
            onChange={(event) => setNewEmail(event.currentTarget.value)}
          />
          <TextField
            label="Contraseña inicial"
            type="password"
            required
            hint="Mínimo 12 caracteres; no puede contener el correo ni el nombre."
            value={newPassword}
            onChange={(event) => setNewPassword(event.currentTarget.value)}
          />
          <SelectField
            label="Idioma"
            value={newLocale}
            onChange={(event) => setNewLocale(event.currentTarget.value)}
          >
            {LOCALES.map((locale) => (
              <option key={locale.value} value={locale.value}>
                {locale.label}
              </option>
            ))}
          </SelectField>
          <Checkbox
            label="Administrador de plataforma"
            checked={newIsAdmin}
            onChange={(event) => setNewIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={details !== null}
        title={`Propiedades de ${details?.displayName ?? ''}`}
        closeLabel="Cerrar"
        size="lg"
        onClose={() => setDetails(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDetails(null)}>
              Cerrar
            </Button>
            <Button onClick={() => details && startEditing(details)}>Editar</Button>
          </>
        }
      >
        {details ? (
          <Stack gap={4}>
            <DescriptionList
              items={[
                { term: 'Identidad', description: details.id },
                { term: 'Nombre', description: details.displayName || '—' },
                { term: 'Correo', description: details.email || '—' },
                {
                  term: 'Correo normalizado',
                  description: details.emailNormalized || '—',
                },
                {
                  term: 'Correo verificado',
                  description: details.emailVerified ? 'Sí' : 'No',
                },
                {
                  term: 'Estado',
                  description:
                    details.status === 'active'
                      ? 'Activo'
                      : details.status === 'suspended'
                        ? 'Suspendido'
                        : 'Eliminado',
                },
                { term: 'Idioma', description: details.locale },
                { term: 'Tema', description: details.theme },
                {
                  term: 'Contraseña',
                  description: details.hasPassword ? 'Configurada' : 'Sin contraseña',
                },
                { term: 'Alta', description: details.createdAt },
                { term: 'Última actualización', description: details.updatedAt },
                {
                  term: 'Desactivado',
                  description: details.deactivatedAt ?? '—',
                },
                {
                  term: 'Organizaciones',
                  description:
                    details.memberships
                      .map(
                        (membership) =>
                          `${membership.organizationName} · ${membership.status} · alta ${membership.createdAt}${membership.joinedAt ? ` · ingreso ${membership.joinedAt}` : ''}`,
                      )
                      .join(', ') || '—',
                },
              ]}
            />
            <Stack gap={2} direction="row">
              <Button size="sm" variant="secondary" onClick={() => changeStatus(details, 'active')}>
                Habilitar
              </Button>
              <Button
                size="sm"
                variant="tertiary"
                disabled={details.id === currentIdentityId}
                onClick={() => changeStatus(details, 'suspended')}
              >
                Deshabilitar
              </Button>
              <Button size="sm" variant="tertiary" onClick={() => setMoving(details)}>
                Mover
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={details.id === currentIdentityId}
                onClick={() => remove(details)}
              >
                Eliminar
              </Button>
            </Stack>
          </Stack>
        ) : null}
      </Dialog>

      <Dialog
        open={editing !== null}
        title={`Editar ${editing?.displayName ?? ''}`}
        closeLabel="Cerrar"
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)}>
              Cancelar
            </Button>
            <Button onClick={saveProfile}>Guardar</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label="Nombre"
            value={editName}
            maxLength={200}
            onChange={(event) => setEditName(event.currentTarget.value)}
          />
          <SelectField
            label="Idioma"
            value={editLocale}
            onChange={(event) => setEditLocale(event.currentTarget.value)}
          >
            {LOCALES.some((locale) => locale.value === editLocale) ? null : (
              <option value={editLocale}>{editLocale}</option>
            )}
            {LOCALES.map((locale) => (
              <option key={locale.value} value={locale.value}>
                {locale.label}
              </option>
            ))}
          </SelectField>
          <Checkbox
            label="Administrador de plataforma"
            checked={editIsAdmin}
            disabled={editing?.id === currentIdentityId}
            onChange={(event) => setEditIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={moving !== null}
        title={`Mover a ${moving?.displayName ?? ''}`}
        closeLabel="Cerrar"
        onClose={() => setMoving(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setMoving(null)}>
              Cancelar
            </Button>
            <Button loading={pending} loadingLabel="Moviendo" onClick={move}>
              Mover
            </Button>
          </>
        }
      >
        <SelectField
          label="Organización destino"
          value={target}
          onChange={(event) => setTarget(event.currentTarget.value)}
        >
          <option value="">Selecciona…</option>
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

function AdminSettings({
  client,
  branding,
  onSaved,
}: {
  client: ApiClient;
  branding: Branding;
  onSaved: (branding: Branding) => void;
}) {
  const { notify } = useToast();
  const [productName, setProductName] = useState(branding.productName);
  const [logoUrl, setLogoUrl] = useState(branding.logoUrl ?? '');
  const [pending, setPending] = useState(false);

  async function save() {
    setPending(true);
    try {
      const saved = await client.updateBranding({
        productName: productName.trim(),
        logoUrl: logoUrl.trim() === '' ? null : logoUrl.trim(),
      });
      onSaved(saved);
      notify({ title: 'Configuración guardada', tone: 'success' });
    } catch (cause) {
      notify({
        title: 'No se pudo guardar',
        description: cause instanceof Error ? cause.message : 'Revisa los valores',
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  return (
    <Stack gap={6}>
      <PageHeader title="Configuración" description="Marca e identidad del producto." />
      <Card>
        <Brand markSrc={logoUrl || undefined} productName={productName || 'NeoID'} />
      </Card>
      <Stack gap={4}>
        <TextField
          label="Nombre del producto"
          value={productName}
          maxLength={40}
          onChange={(event) => setProductName(event.currentTarget.value)}
          hint="Se muestra en el login y en la cabecera."
        />
        <TextField
          label="URL del logo"
          value={logoUrl}
          hint="https://… o una ruta del propio sitio. Déjalo vacío para usar la marca integrada."
          onChange={(event) => setLogoUrl(event.currentTarget.value)}
        />
        <Button loading={pending} loadingLabel="Guardando" onClick={save}>
          Guardar
        </Button>
      </Stack>
    </Stack>
  );
}

export function App({ client }: { client: ApiClient }) {
  const [branding, setBranding] = useState<Branding>({
    productName: 'NeoID',
    logoUrl: null,
  });
  const [theme, setTheme] = useState<'light' | 'dark' | 'system'>('system');

  useEffect(() => {
    const resolved =
      theme === 'system'
        ? window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light'
        : theme;
    document.documentElement.dataset.theme = resolved;
  }, [theme]);

  useEffect(() => {
    let active = true;
    client
      .getBranding()
      .then((result) => {
        if (!active) return;
        setBranding(result);
        document.title = result.productName;
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  return (
    <ToastProvider regionLabel="Notificaciones" closeLabel="Cerrar notificación">
      <Gate
        client={client}
        branding={branding}
        onBranding={setBranding}
        onTheme={setTheme}
      />
    </ToastProvider>
  );
}
