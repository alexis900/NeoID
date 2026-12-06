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
  active: 'common.active',
  invited: 'org.invited',
  suspended: 'common.suspended',
};



export function InvitationsSection({
  invitations,
  onRevoke,
}: {
  invitations: Invitation[] | null;
  onRevoke: (invitation: Invitation) => void;
}) {
  const { t } = useI18n();
  if (invitations === null) return <LoadingState label={t('org.loading-invitations')} />;
  if (invitations.length === 0) {
    return <p>{t('org.no-pending-invitations')}</p>;
  }
  const columns: TableColumn<Invitation>[] = [
    { key: 'email', header: t('admin.email') },
    {
      key: 'actions',
      header: t('org.actions'),
      render: (invitation) => (
        <Button variant="tertiary" size="sm" onClick={() => onRevoke(invitation)}>
          {t('org.revoke')}
        </Button>
      ),
    },
  ];
  return (
    <Table
      rows={invitations}
      columns={columns}
      getRowId={(invitation) => invitation.id}
      caption={t('layout.pending-invitations')}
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
    { key: 'displayName', header: t('org.name') },
    { key: 'email', header: t('admin.email') },
    { key: 'status', header: t('admin.status'), render: (member) => (
        <Badge tone={statusTone[member.status]}>{t(statusLabel[member.status])}</Badge>
      ) },
  ];
  if (error) return <Alert tone="error" title={t('layout.could-not-load-members')}>{error}</Alert>;
  if (loading || members === null) return <LoadingState label={t('org.loading-members')} />;
  if (members.length === 0) {
    return <EmptyState title={t('org.no-members')} description={t('org.invite-the-first-person-in-this-organization')} />;
  }
  return <Table rows={members} columns={columns} getRowId={(member) => member.membershipId} caption={t('org.members')} />;
}
