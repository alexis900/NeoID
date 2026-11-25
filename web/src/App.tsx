import { useEffect, useState } from 'react';
import {
  Alert,
  AppShell,
  Badge,
  Button,
  Dialog,
  EmptyState,
  Header,
  LoadingState,
  Menu,
  MenuItem,
  PageHeader,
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
import type {
  ApiClient,
  AuthSession,
  Invitation,
  Member,
  MemberStatus,
  Organization,
} from './api/types.js';

const statusTone: Record<MemberStatus, 'success' | 'warning' | 'danger'> = {
  active: 'success',
  invited: 'warning',
  suspended: 'danger',
};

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
  onAuthenticated,
}: {
  client: ApiClient;
  onAuthenticated: () => void;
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

  return (
    <main id="neo-main" className="neo-auth">
      <Brand />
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

function Gate({ client }: { client: ApiClient }) {
  const [session, setSession] = useState<AuthSession | null | undefined>(undefined);

  useEffect(() => {
    let active = true;
    client
      .currentSession()
      .then((result) => active && setSession(result))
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
        onAuthenticated={() => {
          client.currentSession().then(setSession).catch(() => setSession(null));
        }}
      />
    );
  }
  return <Shell client={client} />;
}

function Shell({ client }: { client: ApiClient }) {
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

  return (
    <>
      <SkipLink>Saltar al contenido</SkipLink>
      <AppShell
        openNavigationLabel="Abrir navegación"
        closeNavigationLabel="Cerrar navegación"
        header={
          <Header
            breadcrumb={<span>NeoID</span>}
            user={
              <Menu label="AL" triggerLabel="Cuenta de usuario" align="end">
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

export function App({ client }: { client: ApiClient }) {
  return (
    <ToastProvider regionLabel="Notificaciones" closeLabel="Cerrar notificación">
      <Gate client={client} />
    </ToastProvider>
  );
}
