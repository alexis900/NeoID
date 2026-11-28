import { Alert, Badge, Button, EmptyState, LoadingState, Table } from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { Invitation, Member, MemberStatus } from '../api/types.js';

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



export function InvitationsSection({
  invitations,
  onRevoke,
}: {
  invitations: Invitation[] | null;
  onRevoke: (invitation: Invitation) => void;
}) {
  const { t } = useI18n();
  if (invitations === null) return <LoadingState label={t('Cargando invitaciones')} />;
  if (invitations.length === 0) {
    return <p>{t('No hay invitaciones pendientes.')}</p>;
  }
  const columns: TableColumn<Invitation>[] = [
    { key: 'email', header: t('Correo') },
    {
      key: 'actions',
      header: t('Acciones'),
      render: (invitation) => (
        <Button variant="tertiary" size="sm" onClick={() => onRevoke(invitation)}>
          {t('Revocar')}
        </Button>
      ),
    },
  ];
  return (
    <Table
      rows={invitations}
      columns={columns}
      getRowId={(invitation) => invitation.id}
      caption={t('Invitaciones pendientes')}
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
  const { t } = useI18n();
    const columns: TableColumn<Member>[] = [
    { key: 'displayName', header: t('Nombre') },
    { key: 'email', header: t('Correo') },
    { key: 'status', header: t('Estado'), render: (member) => (
        <Badge tone={statusTone[member.status]}>{t(statusLabel[member.status])}</Badge>
      ) },
  ];
  if (error) return <Alert tone="error" title={t('No se pudieron cargar los miembros')}>{error}</Alert>;
  if (loading || members === null) return <LoadingState label={t('Cargando miembros')} />;
  if (members.length === 0) {
    return <EmptyState title={t('Sin miembros')} description={t('Invita a la primera persona de esta organización.')} />;
  }
  return <Table rows={members} columns={columns} getRowId={(member) => member.membershipId} caption={t('Miembros')} />;
}
