import { useEffect, useState } from 'react';
import {
  AppShell,
  Button,
  Dialog,
  Header,
  IconButton,
  LayersIcon,
  Menu,
  MenuItem,
  MoonIcon,
  PageHeader,
  Sidebar,
  SidebarGroup,
  SidebarItem,
  ShieldIcon,
  SkipLink,
  Stack,
  SettingsIcon,
  SunIcon,
  TextField,
  UsersIcon,
  useToast,
} from '@neoui/react';
import { useI18n } from '../i18n.js';
import { MembersSection, InvitationsSection } from '../organizations/Members.js';
import { GroupsSection } from '../organizations/Groups.js';
import { RolesSection } from '../organizations/Roles.js';
import { ApplicationsSection } from '../organizations/Applications.js';
import { AccountSettings } from '../account/AccountSettings.js';
import { useStepUp } from '../account/useStepUp.js';
import { AdminUsers } from '../admin/AdminUsers.js';
import { AdminSettings } from '../admin/AdminSettings.js';
import type { ApiClient, Branding, Invitation, Member, Organization } from '../api/types.js';

export function Shell({
  client,
  identityId,
  activeOrganizationId,
  isAdmin,
  branding,
  onBranding,
  onTheme,
  onLocale,
  theme,
  timezone,
  notifySecurityEmail,
  mfaEnabled,
  passkeyEnabled,
  stepUpFresh,
  onSessionChange,
}: {
  client: ApiClient;
  identityId: string;
  activeOrganizationId: string | null;
  isAdmin: boolean;
  branding: Branding;
  onBranding: (branding: Branding) => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  onLocale: (locale: string) => void;
  theme: 'light' | 'dark' | 'system';
  timezone: string;
  notifySecurityEmail: boolean;
  mfaEnabled: boolean;
  passkeyEnabled: boolean;
  stepUpFresh: boolean;
  onSessionChange: () => void;
}) {
  const { t } = useI18n();
  const [groupsOpenByDefault] = useState(() =>
    typeof window === 'undefined' || !window.matchMedia
      ? true
      : window.matchMedia('(min-width: 768px)').matches,
  );
  const [view, setView] = useState<
    | 'members'
    | 'groups'
    | 'roles'
    | 'applications'
    | 'account'
    | 'users'
    | 'settings'
  >('members');
  const { notify } = useToast();
  const { run: runStepUp, dialog: stepUpDialog } = useStepUp(
    client,
    mfaEnabled,
    passkeyEnabled,
    stepUpFresh,
  );
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [members, setMembers] = useState<Member[] | null>(null);
  const [invitations, setInvitations] = useState<Invitation[] | null>(null);
  const [permissions, setPermissions] = useState<string[]>([]);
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
        setOrganization(
          result.find((item) => item.id === activeOrganizationId) ?? result[0] ?? null,
        );
      })
      .catch(() => active && setError(t('auth.could-not-load-organizations')));
    return () => {
      active = false;
    };
  }, [client]);

  function selectOrganization(item: Organization) {
    if (item.id === organization?.id) return;
    runStepUp(async () => {
      try {
        await client.switchOrganization(item.id);
        setOrganization(item);
        // The destination may require enrollment or verification; refresh the
        // session so the gate renders the right screen.
        onSessionChange();
      } catch {
        notify({ title: t('app.could-not-switch-organization'), tone: 'error' });
      }
    });
  }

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
      .catch(() => active && setError(t('layout.could-not-load-members')));
    client
      .myPermissions(organization.id)
      .then((permissionList) => active && setPermissions(permissionList))
      .catch(() => active && setPermissions([]));
    return () => {
      active = false;
    };
  }, [client, organization]);

  async function revokeInvitation(invitation: Invitation) {
    if (!organization) return;
    try {
      await client.revoke(organization.id, invitation.id);
      setInvitations(await client.listInvitations(organization.id));
      notify({ title: t('layout.invitation-revoked'), tone: 'success' });
    } catch {
      notify({ title: t('app.could-not-revoke'), tone: 'error' });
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
      notify({ title: t('layout.invitation-sent'), tone: 'success' });
    } catch (cause) {
      notify({
        title: t('app.could-not-invite'),
        description: cause instanceof Error ? t(cause.message) : t('common.try-again'),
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
      <SkipLink>{t('layout.skip-to-content')}</SkipLink>
      <AppShell
        openNavigationLabel={t('layout.open-navigation')}
        closeNavigationLabel={t('layout.close-navigation')}
        header={
          <Header
            breadcrumb={<span>{branding.productName}</span>}
            actions={
              <IconButton
                label={dark ? t('auth.switch-to-light-mode') : t('auth.switch-to-dark-mode')}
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
              <Menu label="AL" triggerLabel={t('layout.user-account')} align="end">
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
                  {t('layout.change-theme')}
                </MenuItem>
                <MenuItem onSelect={() => setView('account')}>{t('account.title')}</MenuItem>
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('users')}>{t('admin.users.title')}</MenuItem>
                ) : null}
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('settings')}>{t('admin.settings')}</MenuItem>
                ) : null}
                <MenuItem
                  onSelect={() => {
                    client.logout().finally(() => window.location.reload());
                  }}
                >
                  {t('auth.sign-out')}
                </MenuItem>
              </Menu>
            }
          />
        }
        sidebar={
          <Sidebar label={t('layout.main-navigation')}>
            {isAdmin ? (
              <SidebarGroup label={t('layout.administration')} collapsible defaultOpen={groupsOpenByDefault}>
                <SidebarItem
                  active={view === 'users'}
                  icon={<UsersIcon size={18} />}
                  onClick={() => setView('users')}
                >
                  {t('admin.users.title')}
                </SidebarItem>
                <SidebarItem
                  active={view === 'settings'}
                  icon={<SettingsIcon size={18} />}
                  onClick={() => setView('settings')}
                >
                  {t('admin.settings')}
                </SidebarItem>
              </SidebarGroup>
            ) : null}
            <SidebarGroup label={t('layout.account')} collapsible defaultOpen={groupsOpenByDefault}>
              <SidebarItem
                active={view === 'account'}
                icon={<SettingsIcon size={18} />}
                onClick={() => setView('account')}
              >
                {t('account.title')}
              </SidebarItem>
            </SidebarGroup>
            <SidebarGroup label={t('layout.organization')} collapsible defaultOpen={groupsOpenByDefault}>
              <SidebarItem
                active={view === 'members'}
                icon={<UsersIcon size={18} />}
                onClick={() => setView('members')}
              >
                {t('org.members')}
              </SidebarItem>
              <SidebarItem
                active={view === 'groups'}
                icon={<LayersIcon size={18} />}
                onClick={() => setView('groups')}
              >
                {t('layout.groups')}
              </SidebarItem>
              <SidebarItem
                active={view === 'roles'}
                icon={<ShieldIcon size={18} />}
                onClick={() => setView('roles')}
              >
                {t('layout.roles')}
              </SidebarItem>
              <SidebarItem
                active={view === 'applications'}
                icon={<ShieldIcon size={18} />}
                onClick={() => setView('applications')}
              >
                {t('layout.applications')}
              </SidebarItem>
            </SidebarGroup>
            <SidebarGroup label={t('admin.organizations')} collapsible defaultOpen={groupsOpenByDefault}>
              {organizations.map((item) => (
                <SidebarItem
                  key={item.id}
                  active={item.id === organization?.id}
                  onClick={() => void selectOrganization(item)}
                >
                  {item.name}
                </SidebarItem>
              ))}
            </SidebarGroup>
          </Sidebar>
        }
      >
        {view === 'account' ? (
          <AccountSettings
            client={client}
            initialTheme={theme}
            initialTimezone={timezone}
            initialNotifySecurityEmail={notifySecurityEmail}
            mfaEnabled={mfaEnabled}
            passkeyEnabled={passkeyEnabled}
            stepUpFresh={stepUpFresh}
            onTheme={onTheme}
            onLocale={onLocale}
          />
        ) : view === 'groups' && organization ? (
          <GroupsSection
            client={client}
            organizationId={organization.id}
            permissions={permissions}
            members={members ?? []}
          />
        ) : view === 'roles' && organization ? (
          <RolesSection
            client={client}
            organizationId={organization.id}
            permissions={permissions}
            members={members ?? []}
          />
        ) : view === 'applications' && organization ? (
          <ApplicationsSection
            client={client}
            organizationId={organization.id}
            permissions={permissions}
          />
        ) : view === 'users' ? (
          <AdminUsers
            client={client}
            currentIdentityId={identityId}
            runStepUp={runStepUp}
          />
        ) : view === 'settings' ? (
          <AdminSettings
            client={client}
            branding={branding}
            onSaved={onBranding}
            runStepUp={runStepUp}
          />
        ) : (
          <Stack gap={6}>
            <PageHeader
              title={organization?.name ?? t('layout.organization')}
              description={t('layout.members-and-invitations-of-the-active-organization')}
              actions={
                <Button onClick={() => setInviteOpen(true)} disabled={!organization}>
                  {t('layout.invite-member')}
                </Button>
              }
            />
            <MembersSection members={members} error={error} loading={members === null && !error} />
            <Stack gap={3}>
              <h2>{t('layout.pending-invitations')}</h2>
              <InvitationsSection invitations={invitations} onRevoke={revokeInvitation} />
            </Stack>
          </Stack>
        )}
      </AppShell>

      <Dialog
        open={inviteOpen}
        title={t('layout.invite-member')}
        closeLabel={t('common.close')}
        onClose={() => setInviteOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setInviteOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('admin.sending')} onClick={submitInvitation}>
              {t('layout.send-invitation')}
            </Button>
          </>
        }
      >
        <TextField
          label={t('admin.email-2')}
          type="email"
          required
          value={email}
          onChange={(event) => setEmail(event.currentTarget.value)}
          hint={t('layout.they-will-receive-a-link-to-join')}
        />
      </Dialog>
      {stepUpDialog}
    </>
  );
}
