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
import type {
  ApiClient,
  Application,
  Group,
  OAuthClient,
  Role,
} from '../api/types.js';

function splitList(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

/** Applications, their permissions and their OAuth clients. */
export function ApplicationsSection({
  client,
  organizationId,
  permissions,
}: {
  client: ApiClient;
  organizationId: string;
  permissions: string[];
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [applications, setApplications] = useState<Application[] | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [detail, setDetail] = useState<Application | null>(null);
  const [clients, setClients] = useState<OAuthClient[]>([]);
  const [creatingClient, setCreatingClient] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [policy, setPolicy] = useState('members');
  const [permissionsText, setPermissionsText] = useState('');
  const [allowedGroups, setAllowedGroups] = useState<string[]>([]);
  const [allowedRoles, setAllowedRoles] = useState<string[]>([]);

  const [clientId, setClientId] = useState('');
  const [clientType, setClientType] = useState<'public' | 'confidential'>('public');
  const [redirectUris, setRedirectUris] = useState('');
  const [postLogoutUris, setPostLogoutUris] = useState('');
  const [scopes, setScopes] = useState('');
  const [requirePkce, setRequirePkce] = useState(true);

  const canManage = permissions.includes('org.app.manage');
  const canManageClients = permissions.includes('org.client.manage');

  useEffect(() => {
    let active = true;
    client
      .listApplications(organizationId)
      .then((applicationList) => active && setApplications(applicationList))
      .catch(
        () => active && setError(t('org.could-not-load-applications')),
      );
    // Groups and roles are only needed to create applications with a
    // restrictive policy; a member without those permissions can still read
    // the application list.
    Promise.all([
      client.listGroups(organizationId),
      client.listRoles(organizationId),
    ])
      .then(([groupList, roleList]) => {
        if (!active) return;
        setGroups(groupList);
        setRoles(roleList);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client, organizationId, t]);

  function startNew() {
    setSlug('');
    setName('');
    setDescription('');
    setPolicy('members');
    setPermissionsText('');
    setAllowedGroups([]);
    setAllowedRoles([]);
    setCreating(true);
  }

  async function save() {
    setPending(true);
    setError(null);
    try {
      const created = await client.createApplication(organizationId, {
        slug,
        name,
        description,
        accessPolicy: policy,
        permissions: splitList(permissionsText),
        allowedGroups,
        allowedRoles,
      });
      setApplications(await client.listApplications(organizationId));
      setCreating(false);
      notify({ title: t('org.application-created'), tone: 'success' });
      setDetail(created);
      await openClients(created);
    } catch {
      setError(t('org.could-not-create-the-application'));
    } finally {
      setPending(false);
    }
  }

  async function openClients(application: Application) {
    setDetail(application);
    setSecret(null);
    try {
      setClients(await client.listClients(organizationId, application.id));
    } catch {
      setError(t('org.could-not-load-clients'));
    }
  }

  async function saveClient() {
    if (!detail) return;
    setPending(true);
    setError(null);
    try {
      const created = await client.createClient(organizationId, detail.id, {
        clientId,
        clientType,
        redirectUris: splitList(redirectUris),
        postLogoutUris: splitList(postLogoutUris),
        allowedScopes: splitList(scopes),
        requirePkce,
      });
      setClients(await client.listClients(organizationId, detail.id));
      setCreatingClient(false);
      setSecret(created.secret ?? null);
      setClientId('');
      setRedirectUris('');
      setPostLogoutUris('');
      setScopes('');
      notify({ title: t('org.client-created'), tone: 'success' });
    } catch {
      setError(t('org.could-not-create-the-client'));
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<Application>[] = [
    { key: 'name', header: t('org.name') },
    { key: 'slug', header: t('org.slug') },
    { key: 'accessPolicy', header: t('org.access-policy') },
    {
      key: 'permissions',
      header: t('org.permissions'),
      render: (application) => application.permissions.length,
    },
    {
      key: 'actions',
      header: t('org.actions'),
      render: (application) => (
        <Button
          size="sm"
          variant="tertiary"
          onClick={() => void openClients(application)}
        >
          {t('org.clients')}
        </Button>
      ),
    },
  ];

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('layout.applications')}
        description={t(
          'org.oauth-clients-redirect-uris-scopes-and-access',
        )}
        actions={
          canManage ? <Button onClick={startNew}>{t('org.new-application')}</Button> : undefined
        }
      />
      {error ? (
        <Alert tone="error" title={t('common.error')}>
          {error}
        </Alert>
      ) : null}
      {applications === null ? (
        <LoadingState label={t('org.loading-applications')} />
      ) : applications.length === 0 ? (
        <EmptyState
          title={t('org.no-applications')}
          description={t('org.register-the-first-application-of-this-organization')}
        />
      ) : (
        <Table
          rows={applications}
          columns={columns}
          getRowId={(application) => application.id}
          caption={t('layout.applications')}
        />
      )}

      <Dialog
        open={creating}
        title={t('org.new-application')}
        closeLabel={t('common.close')}
        size="lg"
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('common.saving')} onClick={save}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('org.slug')}
            value={slug}
            required
            onChange={(event) => setSlug(event.currentTarget.value)}
            hint={t('org.lowercase-letters-and-numbers-no-hyphens-it')}
          />
          <TextField
            label={t('org.name')}
            value={name}
            required
            onChange={(event) => setName(event.currentTarget.value)}
          />
          <TextField
            label={t('org.description')}
            value={description}
            onChange={(event) => setDescription(event.currentTarget.value)}
          />
          <SelectField
            label={t('org.access-policy')}
            value={policy}
            onChange={(event) => setPolicy(event.currentTarget.value)}
          >
            <option value="open">{t('org.open-to-members')}</option>
            <option value="members">{t('org.members-only')}</option>
            <option value="groups">{t('org.specific-groups')}</option>
            <option value="roles">{t('org.specific-roles')}</option>
          </SelectField>
          <TextField
            label={t('org.permissions')}
            value={permissionsText}
            onChange={(event) => setPermissionsText(event.currentTarget.value)}
            hint={t('org.comma-separated-they-must-use-the-application')}
          />
          {policy === 'groups'
            ? groups.map((group) => (
                <Checkbox
                  key={group.id}
                  label={group.name}
                  checked={allowedGroups.includes(group.id)}
                  onChange={(event) => {
                    const checked = event.currentTarget.checked;
                    setAllowedGroups((current) =>
                      checked
                        ? [...current, group.id]
                        : current.filter((item) => item !== group.id),
                    );
                  }}
                />
              ))
            : null}
          {policy === 'roles'
            ? roles.map((role) => (
                <Checkbox
                  key={role.id}
                  label={`${role.name} (${role.key})`}
                  checked={allowedRoles.includes(role.id)}
                  onChange={(event) => {
                    const checked = event.currentTarget.checked;
                    setAllowedRoles((current) =>
                      checked
                        ? [...current, role.id]
                        : current.filter((item) => item !== role.id),
                    );
                  }}
                />
              ))
            : null}
        </Stack>
      </Dialog>

      <Dialog
        open={detail !== null}
        title={detail?.name ?? t('org.application')}
        closeLabel={t('common.close')}
        size="lg"
        onClose={() => setDetail(null)}
      >
        <Stack gap={4}>
          <Stack gap={2}>
            <strong>{t('org.permissions')}</strong>
            <span>{detail?.permissions.join(', ') || t('org.no-permissions')}</span>
          </Stack>
          <Stack gap={2}>
            <strong>{t('org.oauth-clients')}</strong>
            {clients.length === 0 ? <p>{t('org.no-clients')}</p> : null}
            {clients.map((item) => (
              <span key={item.id}>
                {item.clientId} · {item.clientType} ·{' '}
                {item.redirectUris.join(', ')}
              </span>
            ))}
            {canManageClients ? (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setCreatingClient(true)}
              >
                {t('org.new-client')}
              </Button>
            ) : null}
          </Stack>
          {secret ? (
            <Alert tone="warning" title={t('org.save-the-client-secret')}>
              {secret}
            </Alert>
          ) : null}
        </Stack>
      </Dialog>

      <Dialog
        open={creatingClient}
        title={t('org.new-oauth-client')}
        closeLabel={t('common.close')}
        size="lg"
        onClose={() => setCreatingClient(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreatingClient(false)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('common.saving')} onClick={saveClient}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('org.client-id')}
            value={clientId}
            required
            onChange={(event) => setClientId(event.currentTarget.value)}
          />
          <SelectField
            label={t('org.client-type')}
            value={clientType}
            onChange={(event) =>
              setClientType(event.currentTarget.value as 'public' | 'confidential')
            }
          >
            <option value="public">{t('org.public-pkce')}</option>
            <option value="confidential">{t('org.confidential')}</option>
          </SelectField>
          <TextField
            label={t('org.redirect-uris')}
            value={redirectUris}
            required
            onChange={(event) => setRedirectUris(event.currentTarget.value)}
            hint={t('org.comma-separated-exact-match')}
          />
          <TextField
            label={t('org.post-logout-uris')}
            value={postLogoutUris}
            onChange={(event) => setPostLogoutUris(event.currentTarget.value)}
          />
          <TextField
            label={t('org.allowed-scopes')}
            value={scopes}
            required
            onChange={(event) => setScopes(event.currentTarget.value)}
            hint="openid profile email offline_access neoid.permissions …"
          />
          <Checkbox
            label={t('org.require-pkce')}
            checked={requirePkce}
            onChange={(event) => setRequirePkce(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>
    </Stack>
  );
}
