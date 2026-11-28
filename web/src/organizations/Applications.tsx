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
        () => active && setError(t('No se pudieron cargar las aplicaciones')),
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
      notify({ title: t('Aplicación creada'), tone: 'success' });
      setDetail(created);
      await openClients(created);
    } catch {
      setError(t('No se pudo crear la aplicación'));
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
      setError(t('No se pudieron cargar los clientes'));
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
      notify({ title: t('Cliente creado'), tone: 'success' });
    } catch {
      setError(t('No se pudo crear el cliente'));
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<Application>[] = [
    { key: 'name', header: t('Nombre') },
    { key: 'slug', header: t('Slug') },
    { key: 'accessPolicy', header: t('Política de acceso') },
    {
      key: 'permissions',
      header: t('Permisos'),
      render: (application) => application.permissions.length,
    },
    {
      key: 'actions',
      header: t('Acciones'),
      render: (application) => (
        <Button
          size="sm"
          variant="tertiary"
          onClick={() => void openClients(application)}
        >
          {t('Clientes')}
        </Button>
      ),
    },
  ];

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Aplicaciones')}
        description={t(
          'Clientes OAuth, redirect URIs, scopes y políticas de acceso.',
        )}
        actions={
          canManage ? <Button onClick={startNew}>{t('Nueva aplicación')}</Button> : undefined
        }
      />
      {error ? (
        <Alert tone="error" title={t('Error')}>
          {error}
        </Alert>
      ) : null}
      {applications === null ? (
        <LoadingState label={t('Cargando aplicaciones')} />
      ) : applications.length === 0 ? (
        <EmptyState
          title={t('Sin aplicaciones')}
          description={t('Registra la primera aplicación de esta organización.')}
        />
      ) : (
        <Table
          rows={applications}
          columns={columns}
          getRowId={(application) => application.id}
          caption={t('Aplicaciones')}
        />
      )}

      <Dialog
        open={creating}
        title={t('Nueva aplicación')}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
              {t('Guardar')}
            </Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Slug')}
            value={slug}
            required
            onChange={(event) => setSlug(event.currentTarget.value)}
            hint={t('Minúsculas y números, sin guiones. No se puede cambiar.')}
          />
          <TextField
            label={t('Nombre')}
            value={name}
            required
            onChange={(event) => setName(event.currentTarget.value)}
          />
          <TextField
            label={t('Descripción')}
            value={description}
            onChange={(event) => setDescription(event.currentTarget.value)}
          />
          <SelectField
            label={t('Política de acceso')}
            value={policy}
            onChange={(event) => setPolicy(event.currentTarget.value)}
          >
            <option value="open">{t('Abierta a miembros')}</option>
            <option value="members">{t('Solo miembros')}</option>
            <option value="groups">{t('Grupos concretos')}</option>
            <option value="roles">{t('Roles concretos')}</option>
          </SelectField>
          <TextField
            label={t('Permisos')}
            value={permissionsText}
            onChange={(event) => setPermissionsText(event.currentTarget.value)}
            hint={t('Separados por comas. Deben usar el prefijo de la aplicación.')}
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
        title={detail?.name ?? t('Aplicación')}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setDetail(null)}
      >
        <Stack gap={4}>
          <Stack gap={2}>
            <strong>{t('Permisos')}</strong>
            <span>{detail?.permissions.join(', ') || t('Sin permisos')}</span>
          </Stack>
          <Stack gap={2}>
            <strong>{t('Clientes OAuth')}</strong>
            {clients.length === 0 ? <p>{t('Sin clientes.')}</p> : null}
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
                {t('Nuevo cliente')}
              </Button>
            ) : null}
          </Stack>
          {secret ? (
            <Alert tone="warning" title={t('Guarda el secreto del cliente')}>
              {secret}
            </Alert>
          ) : null}
        </Stack>
      </Dialog>

      <Dialog
        open={creatingClient}
        title={t('Nuevo cliente OAuth')}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setCreatingClient(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreatingClient(false)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Guardando')} onClick={saveClient}>
              {t('Guardar')}
            </Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Client ID')}
            value={clientId}
            required
            onChange={(event) => setClientId(event.currentTarget.value)}
          />
          <SelectField
            label={t('Tipo de cliente')}
            value={clientType}
            onChange={(event) =>
              setClientType(event.currentTarget.value as 'public' | 'confidential')
            }
          >
            <option value="public">{t('Público (PKCE)')}</option>
            <option value="confidential">{t('Confidencial')}</option>
          </SelectField>
          <TextField
            label={t('Redirect URIs')}
            value={redirectUris}
            required
            onChange={(event) => setRedirectUris(event.currentTarget.value)}
            hint={t('Separadas por comas. Coincidencia exacta.')}
          />
          <TextField
            label={t('Post-logout URIs')}
            value={postLogoutUris}
            onChange={(event) => setPostLogoutUris(event.currentTarget.value)}
          />
          <TextField
            label={t('Scopes permitidos')}
            value={scopes}
            required
            onChange={(event) => setScopes(event.currentTarget.value)}
            hint="openid profile email offline_access neoid.permissions …"
          />
          <Checkbox
            label={t('Exigir PKCE')}
            checked={requirePkce}
            onChange={(event) => setRequirePkce(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>
    </Stack>
  );
}
