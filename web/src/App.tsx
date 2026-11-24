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
import type {
  ApiClient,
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
              <Menu label="AL" triggerLabel="Cuenta de usuario">
                <MenuItem>Cerrar sesión</MenuItem>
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
      <Shell client={client} />
    </ToastProvider>
  );
}
