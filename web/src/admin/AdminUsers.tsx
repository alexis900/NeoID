import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Checkbox,
  DescriptionList,
  Dialog,
  IconButton,
  MoreIcon,
  PageHeader,
  SelectField,
  Stack,
  Table,
  TextField,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { LOCALES as UI_LOCALES, useI18n } from '../i18n.js';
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
      setError(t('admin.could-not-load-users'));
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
        notify({ title: t('admin.status-updated'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-change-the-status'), tone: 'error' });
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
        notify({ title: t('admin.user-deleted'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-delete'), tone: 'error' });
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
        notify({ title: t('admin.second-factor-reset'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-reset-the-second-factor'), tone: 'error' });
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
        notify({ title: t('admin.user-updated'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('admin.could-not-update'),
          description: cause instanceof Error ? t(cause.message) : t('admin.check-the-values'),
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
        notify({ title: t('admin.user-created'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('admin.could-not-create'),
          description: cause instanceof Error ? t(cause.message) : t('admin.check-the-details'),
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
        notify({ title: t('admin.user-moved'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-move'), tone: 'error' });
      } finally {
        setPending(false);
      }
    });
  }

  const columns: TableColumn<AdminUser>[] = [
    {
      key: 'displayName',
      header: t('org.name'),
      render: (user) => (
        <>
          {user.displayName || '—'}
          {user.id === currentIdentityId ? ` · ${t('admin.you')}` : ''}
          {user.isAdmin ? ` · ${t('admin.admin')}` : ''}
        </>
      ),
    },
    {
      key: 'email',
      header: t('admin.email'),
      render: (user) => (
        <>
          {user.email || '—'}
          {user.emailVerified ? ' ✓' : ''}
        </>
      ),
    },
    {
      key: 'status',
      header: t('admin.status'),
      render: (user) => (
        <Badge tone={user.status === 'active' ? 'success' : user.status === 'suspended' ? 'warning' : 'danger'}>
          {t(user.status === 'active' ? 'common.active' : user.status === 'suspended' ? 'common.suspended' : 'common.removed')}
        </Badge>
      ),
    },
    {
      key: 'mfaEnabled',
      header: t('admin.second-factor'),
      render: (user) => (
        <Badge tone={user.mfaEnabled ? 'success' : 'neutral'}>
          {t(user.mfaEnabled ? 'common.configured' : 'common.not-configured')}
        </Badge>
      ),
    },
    { key: 'locale', header: t('account.language') },
    { key: 'createdAt', header: t('admin.created') },
    {
      key: 'memberships',
      header: t('admin.organizations'),
      render: (user) => user.memberships.map((membership) => membership.organizationName).join(', ') || '—',
    },
    {
      key: 'actions',
      header: t('org.actions'),
      render: (user) => (
        <IconButton
          label={`${t('admin.properties-of')} ${user.displayName}`}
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
        title={t('admin.users.title')}
        description={t('admin.lifecycle-and-organization-membership')}
        actions={<Button onClick={() => setCreating(true)}>{t('admin.new-user')}</Button>}
      />
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <div className="neo-search">
          <TextField
            label={t('common.search')}
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          <Button type="submit">{t('common.search')}</Button>
        </div>
      </form>
      {error ? <Alert tone="error" title={t('common.error')}>{error}</Alert> : null}
      <Table rows={users} columns={columns} getRowId={(user) => user.id} caption={t('admin.users.title')} />
      <Dialog
        open={creating}
        title={t('admin.new-user')}
        closeLabel={t('common.close')}
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={createUser}>{t('common.create')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('org.name')}
            value={newName}
            onChange={(event) => setNewName(event.currentTarget.value)}
          />
          <TextField
            label={t('admin.email-2')}
            type="email"
            required
            value={newEmail}
            onChange={(event) => setNewEmail(event.currentTarget.value)}
          />
          <TextField
            label={t('admin.initial-password')}
            type="password"
            required
            hint={t('account.at-least-12-characters-it-cannot-contain')}
            value={newPassword}
            onChange={(event) => setNewPassword(event.currentTarget.value)}
          />
          <SelectField
            label={t('account.language')}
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
            label={t('admin.platform-administrator')}
            checked={newIsAdmin}
            onChange={(event) => setNewIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={details !== null}
        title={`${t('admin.properties-of')} ${details?.displayName ?? ''}`}
        closeLabel={t('common.close')}
        size="lg"
        onClose={() => setDetails(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDetails(null)}>
              {t('common.close')}
            </Button>
            <Button onClick={() => details && startEditing(details)}>{t('common.edit')}</Button>
          </>
        }
      >
        {details ? (
          <Stack gap={4}>
            <DescriptionList
              items={[
                { term: t('admin.identity'), description: details.id },
                { term: t('org.name'), description: details.displayName || '—' },
                { term: t('admin.email'), description: details.email || '—' },
                {
                  term: t('admin.normalized-email'),
                  description: details.emailNormalized || '—',
                },
                {
                  term: t('admin.email-verified'),
                  description: details.emailVerified ? t('common.yes') : t('common.no'),
                },
                {
                  term: t('account.avatar.title'),
                  description: details.hasAvatar
                    ? t('admin.with-image')
                    : t('admin.without-image'),
                },
                {
                  term: t('admin.status'),
                  description:
                    t(
                      details.status === 'active'
                        ? 'common.active'
                        : details.status === 'suspended'
                          ? 'common.suspended'
                          : 'common.removed',
                    ),
                },
                { term: t('account.language'), description: details.locale },
                { term: t('account.theme'), description: details.theme },
                {
                  term: t('admin.password'),
                  description: details.hasPassword ? t('admin.configured') : t('admin.no-password'),
                },
                {
                  term: t('admin.second-factor'),
                  description: details.mfaEnabled ? t('common.configured') : t('common.not-configured'),
                },
                { term: t('admin.created'), description: details.createdAt },
                { term: t('admin.last-update'), description: details.updatedAt },
                {
                  term: t('admin.deactivated'),
                  description: details.deactivatedAt ?? '—',
                },
                {
                  term: t('admin.organizations'),
                  description:
                    details.memberships
                      .map(
                        (membership) =>
                          `${membership.organizationName} · ${t(membership.status === 'active' ? 'common.active' : membership.status === 'suspended' ? 'common.suspended' : 'common.removed')} · ${t('admin.created-2')} ${membership.createdAt}${membership.joinedAt ? ` · ${t('admin.joined')} ${membership.joinedAt}` : ''}`,
                      )
                      .join(', ') || '—',
                },
              ]}
            />
            <Stack gap={2} direction="row">
              <Button size="sm" variant="secondary" onClick={() => changeStatus(details, 'active')}>
                {t('admin.enable')}
              </Button>
              <Button
                size="sm"
                variant="tertiary"
                disabled={details.id === currentIdentityId}
                onClick={() => changeStatus(details, 'suspended')}
              >
                {t('admin.disable')}
              </Button>
              <Button size="sm" variant="tertiary" onClick={() => setMoving(details)}>
                {t('admin.move')}
              </Button>
              <Button
                size="sm"
                variant="tertiary"
                disabled={!details.mfaEnabled || details.id === currentIdentityId}
                onClick={() => resetMfa(details)}
              >
                {t('admin.reset-second-factor')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={details.id === currentIdentityId}
                onClick={() => remove(details)}
              >
                {t('common.delete')}
              </Button>
            </Stack>
          </Stack>
        ) : null}
      </Dialog>

      <Dialog
        open={editing !== null}
        title={`${t('common.edit')} ${editing?.displayName ?? ''}`}
        closeLabel={t('common.close')}
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={saveProfile}>{t('common.save')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('org.name')}
            value={editName}
            maxLength={200}
            onChange={(event) => setEditName(event.currentTarget.value)}
          />
          <SelectField
            label={t('account.language')}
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
            label={t('admin.platform-administrator')}
            checked={editIsAdmin}
            disabled={editing?.id === currentIdentityId}
            onChange={(event) => setEditIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={moving !== null}
        title={`${t('admin.move-to')} ${moving?.displayName ?? ''}`}
        closeLabel={t('common.close')}
        onClose={() => setMoving(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setMoving(null)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('admin.moving')} onClick={move}>
              {t('admin.move')}
            </Button>
          </>
        }
      >
        <SelectField
          label={t('admin.target-organization')}
          value={target}
          onChange={(event) => setTarget(event.currentTarget.value)}
        >
          <option value="">{t('admin.select')}</option>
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
