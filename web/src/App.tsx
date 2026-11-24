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
import type { ApiClient, Member, MemberStatus, Organization } from './api/types.js';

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
    setError(null);
    client
      .listMembers(organization.id)
      .then((result) => active && setMembers(result))
      .catch(() => active && setError('No se pudieron cargar los miembros'));
    return () => {
      active = false;
    };
  }, [client, organization]);

  async function submitInvitation() {
    if (!organization) return;
    setPending(true);
    try {
      await client.invite(organization.id, email.trim());
      const refreshed = await client.listMembers(organization.id);
      setMembers(refreshed);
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
