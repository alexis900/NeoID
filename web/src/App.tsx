import { useEffect, useRef, useState } from 'react';
import {
  Alert,
  AppShell,
  Badge,
  Button,
  Card,
  Checkbox,
  DescriptionList,
  Dialog,
  Disclosure,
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
  Switch,
  Table,
  TextField,
  ToastProvider,
  useToast,
} from '@neoui/react';
import type { TableColumn } from '@neoui/react';
import { Brand } from './Brand.js';
import { I18nProvider, LOCALES as UI_LOCALES, useI18n } from './i18n.js';
import { MoonIcon, MoreIcon, SettingsIcon, SunIcon, UsersIcon } from './icons.js';
import type {
  AdminUser,
  ApiClient,
  AuthSession,
  Branding,
  EmailSettings,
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
  if (invitations === null) return <LoadingState label="Cargando invitaciones" />;
  if (invitations.length === 0) {
    return <p>No hay invitaciones pendientes.</p>;
  }
  const columns: TableColumn<Invitation>[] = [
    { key: 'email', header: t('Correo') },
    {
      key: 'actions',
      header: t('Acciones'),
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
    { key: 'name', header: t('Nombre') },
    { key: 'email', header: t('Correo') },
    { key: 'status', header: t('Estado'), render: (member) => (
        <Badge tone={statusTone[member.status]}>{t(statusLabel[member.status])}</Badge>
      ) },
  ];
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
  initialResetToken,
}: {
  client: ApiClient;
  branding: Branding;
  onAuthenticated: () => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  initialResetToken?: string | null;
}) {
  const { t } = useI18n();
  const [mode, setMode] = useState<'login' | 'reset'>(
    initialResetToken ? 'reset' : 'login',
  );
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState(initialResetToken ?? '');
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
        setNotice(t('Si la cuenta existe, recibirás un enlace de recuperación.'));
      } else {
        await client.confirmPasswordReset(token.trim(), password);
        setNotice(t('Contraseña actualizada. Ya puedes iniciar sesión.'));
        setToken('');
        setMode('login');
      }
    } catch {
      setError(t('No se pudo completar la operación. Revisa los datos e inténtalo de nuevo.'));
    } finally {
      setPending(false);
    }
  }

  async function resendVerification() {
    setError(null);
    setNotice(null);
    if (email.trim() === '') {
      setError(t('Escribe tu correo electrónico.'));
      return;
    }
    setPending(true);
    try {
      await client.requestEmailVerification(email.trim());
      setNotice(t('Si la cuenta existe y no está verificada, recibirás un correo.'));
    } catch {
      setError(t('No se pudo solicitar la verificación.'));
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
          label={dark ? t('Cambiar a modo claro') : t('Cambiar a modo oscuro')}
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
      <h1>{mode === 'login' ? t('Iniciar sesión') : t('Recuperar cuenta')}</h1>
      <p>{t('Accede a la consola de NeoID con tu cuenta.')}</p>
      {error ? <Alert tone="error" title={t('Error')}>{error}</Alert> : null}
      {notice ? <Alert tone="success" title={t('Hecho')}>{notice}</Alert> : null}
      <Stack gap={4}>
        <TextField
          label={t('Correo electrónico')}
          type="email"
          required
          value={email}
          onChange={(event) => setEmail(event.currentTarget.value)}
        />
        {mode === 'reset' ? (
          <TextField
            label={t('Token de recuperación')}
            hint={t('Déjalo vacío para solicitar uno nuevo.')}
            value={token}
            onChange={(event) => setToken(event.currentTarget.value)}
          />
        ) : null}
        <TextField
          label={t('Contraseña')}
          type="password"
          required={mode === 'login' || token.trim() !== ''}
          value={password}
          onChange={(event) => setPassword(event.currentTarget.value)}
        />
        <Button loading={pending} loadingLabel={t('Enviando')} onClick={submit}>
          {mode === 'login' ? t('Entrar') : t('Continuar')}
        </Button>
        <Button variant="tertiary" onClick={() => setMode(mode === 'login' ? 'reset' : 'login')}>
          {mode === 'login' ? t('He olvidado mi contraseña') : t('Volver al inicio de sesión')}
        </Button>
        {mode === 'login' ? (
          <Button variant="tertiary" onClick={resendVerification}>
            {t('Reenviar verificación de correo')}
          </Button>
        ) : null}
      </Stack>
    </main>
  );
}

function VerificationScreen({
  status,
  branding,
  onContinue,
}: {
  status: 'pending' | 'done' | 'error';
  branding: Branding;
  onContinue: () => void;
}) {
  const { t } = useI18n();
  return (
    <main id="neo-main" className="neo-auth">
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{t('Verificar correo')}</h1>
      {status === 'pending' ? <LoadingState label={t('Verificando correo')} /> : null}
      {status === 'done' ? (
        <Alert tone="success" title={t('Hecho')}>
          {t('Correo verificado. Ya puedes iniciar sesión.')}
        </Alert>
      ) : null}
      {status === 'error' ? (
        <Alert tone="error" title={t('Error')}>
          {t('El enlace no es válido o ha caducado.')}
        </Alert>
      ) : null}
      {status === 'pending' ? null : (
        <Button onClick={onContinue}>{t('Continuar')}</Button>
      )}
    </main>
  );
}

function InvitationAccept({
  client,
  token,
}: {
  client: ApiClient;
  token: string;
}) {  const { t } = useI18n();
  const { notify } = useToast();
  const [info, setInfo] = useState<{ organizationName: string; email: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let active = true;
    client
      .invitationInfo(token)
      .then((result) => active && setInfo(result))
      .catch(() => active && setError(t('La invitación no es válida o ha caducado.')));
    return () => {
      active = false;
    };
  }, [client, t, token]);

  async function accept() {
    setPending(true);
    try {
      await client.acceptInvitation(token);
      notify({ title: t('Invitación aceptada'), tone: 'success' });
      window.history.replaceState({}, '', window.location.pathname);
      window.location.reload();
    } catch {
      notify({ title: t('No se pudo aceptar la invitación'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  return (
    <main id="neo-main" className="neo-auth">
      <Brand />
      <h1>{t('Aceptar invitación')}</h1>
      {error ? <Alert tone="error" title={t('Error')}>{error}</Alert> : null}
      {info ? (
        <Stack gap={4}>
          <p>
            {t('Te han invitado a')} <strong>{info.organizationName}</strong>{' '}
            {t('con el correo')} <strong>{info.email}</strong>.
          </p>
          <Button loading={pending} loadingLabel={t('Aceptando')} onClick={accept}>
            {t('Aceptar invitación')}
          </Button>
        </Stack>
      ) : error ? null : (
        <LoadingState label={t('Cargando invitación')} />
      )}
    </main>
  );
}

function Gate({
  client,
  branding,
  onBranding,
  onTheme,
  onLocale,
  theme,
}: {
  client: ApiClient;
  branding: Branding;
  onBranding: (branding: Branding) => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  onLocale: (locale: string) => void;
  theme: 'light' | 'dark' | 'system';
}) {
  const [session, setSession] = useState<AuthSession | null | undefined>(undefined);
  const [inviteToken] = useState(() =>
    typeof window === 'undefined'
      ? null
      : new URLSearchParams(window.location.search).get('invite'),
  );
  const [verifyToken, setVerifyToken] = useState(() =>
    typeof window === 'undefined'
      ? null
      : new URLSearchParams(window.location.search).get('verify'),
  );
  const [resetToken, setResetToken] = useState(() =>
    typeof window === 'undefined'
      ? null
      : new URLSearchParams(window.location.search).get('reset'),
  );
  const [verification, setVerification] = useState<'pending' | 'done' | 'error'>(
    'pending',
  );
  const verificationStarted = useRef(false);

  useEffect(() => {
    if (!inviteToken || typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    url.searchParams.delete('invite');
    window.history.replaceState({}, '', url);
  }, [inviteToken]);

  useEffect(() => {
    if (!verifyToken || typeof window === 'undefined') return;
    if (verificationStarted.current) return;
    verificationStarted.current = true;
    const url = new URL(window.location.href);
    url.searchParams.delete('verify');
    window.history.replaceState({}, '', url);
    client
      .verifyEmail(verifyToken)
      .then(() => setVerification('done'))
      .catch(() => setVerification('error'));
  }, [client, verifyToken]);

  useEffect(() => {
    if (!resetToken || typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    url.searchParams.delete('reset');
    window.history.replaceState({}, '', url);
  }, [resetToken]);

  useEffect(() => {
    let active = true;
    client
      .currentSession()
      .then((result) => {
        if (!active) return;
        setSession(result);
        if (result) {
          onTheme(result.theme);
          onLocale(result.locale.startsWith('en') ? 'en' : 'es');
        }
      })
      .catch(() => active && setSession(null));
    return () => {
      active = false;
    };
  }, [client]);

  if (verifyToken) {
    return (
      <VerificationScreen
        status={verification}
        branding={branding}
        onContinue={() => setVerifyToken(null)}
      />
    );
  }

  if (resetToken) {
    return (
      <LoginScreen
        client={client}
        branding={branding}
        initialResetToken={resetToken}
        onTheme={onTheme}
        onAuthenticated={() => {
          setResetToken(null);
          client.currentSession().then(setSession).catch(() => setSession(null));
        }}
      />
    );
  }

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
  if (inviteToken) {
    return <InvitationAccept client={client} token={inviteToken} />;
  }

  return (
    <Shell
      client={client}
      identityId={session.identityId}
      activeOrganizationId={session.organizationId}
      isAdmin={session.isAdmin}
      branding={branding}
      onBranding={onBranding}
      onTheme={onTheme}
      onLocale={onLocale}
      theme={theme}
      timezone={session.timezone}
      notifySecurityEmail={session.notifySecurityEmail}
    />
  );
}

function Shell({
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
}) {
  const { t } = useI18n();
  const [groupsOpenByDefault] = useState(() =>
    typeof window === 'undefined' || !window.matchMedia
      ? true
      : window.matchMedia('(min-width: 768px)').matches,
  );
  const [view, setView] = useState<'members' | 'account' | 'users' | 'settings'>('members');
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
        setOrganization(
          result.find((item) => item.id === activeOrganizationId) ?? result[0] ?? null,
        );
      })
      .catch(() => active && setError(t('No se pudieron cargar las organizaciones')));
    return () => {
      active = false;
    };
  }, [client]);

  async function selectOrganization(item: Organization) {
    if (item.id === organization?.id) return;
    try {
      await client.switchOrganization(item.id);
      setOrganization(item);
    } catch {
      notify({ title: t('No se pudo cambiar de organización'), tone: 'error' });
    }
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
      .catch(() => active && setError(t('No se pudieron cargar los miembros')));
    return () => {
      active = false;
    };
  }, [client, organization]);

  async function revokeInvitation(invitation: Invitation) {
    if (!organization) return;
    try {
      await client.revoke(organization.id, invitation.id);
      setInvitations(await client.listInvitations(organization.id));
      notify({ title: t('Invitación revocada'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo revocar'), tone: 'error' });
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
      notify({ title: t('Invitación enviada'), tone: 'success' });
    } catch (cause) {
      notify({
        title: t('No se pudo invitar'),
        description: cause instanceof Error ? cause.message : t('Inténtalo de nuevo'),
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
      <SkipLink>{t('Saltar al contenido')}</SkipLink>
      <AppShell
        openNavigationLabel={t('Abrir navegación')}
        closeNavigationLabel={t('Cerrar navegación')}
        header={
          <Header
            breadcrumb={<span>{branding.productName}</span>}
            actions={
              <IconButton
                label={dark ? t('Cambiar a modo claro') : t('Cambiar a modo oscuro')}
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
              <Menu label="AL" triggerLabel={t('Cuenta de usuario')} align="end">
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
                <MenuItem onSelect={() => setView('account')}>{t('Mi cuenta')}</MenuItem>
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('users')}>{t('Usuarios')}</MenuItem>
                ) : null}
                {isAdmin ? (
                  <MenuItem onSelect={() => setView('settings')}>{t('Configuración')}</MenuItem>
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
          <Sidebar label={t('Navegación principal')}>
            {isAdmin ? (
              <SidebarGroup label={t('Administración')} collapsible defaultOpen={groupsOpenByDefault}>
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
            <SidebarGroup label="Cuenta" collapsible defaultOpen={groupsOpenByDefault}>
              <SidebarItem
                active={view === 'account'}
                icon={<SettingsIcon size={18} />}
                onClick={() => setView('account')}
              >
                {t('Mi cuenta')}
              </SidebarItem>
            </SidebarGroup>
            <SidebarGroup label={t('Organizaciones')} collapsible defaultOpen={groupsOpenByDefault}>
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
            onTheme={onTheme}
            onLocale={onLocale}
          />
        ) : view === 'users' ? (
          <AdminUsers client={client} currentIdentityId={identityId} />
        ) : view === 'settings' ? (
          <AdminSettings client={client} branding={branding} onSaved={onBranding} />
        ) : (
          <Stack gap={6}>
            <PageHeader
              title={organization?.name ?? t('Organización')}
              description={t('Miembros e invitaciones de la organización activa.')}
              actions={
                <Button onClick={() => setInviteOpen(true)} disabled={!organization}>
                  Invitar miembro
                </Button>
              }
            />
            <MembersSection members={members} error={error} loading={members === null && !error} />
            <Stack gap={3}>
              <h2>{t('Invitaciones pendientes')}</h2>
              <InvitationsSection invitations={invitations} onRevoke={revokeInvitation} />
            </Stack>
          </Stack>
        )}
      </AppShell>

      <Dialog
        open={inviteOpen}
        title={t('Invitar miembro')}
        closeLabel={t('Cerrar')}
        onClose={() => setInviteOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setInviteOpen(false)}>
              Cancelar
            </Button>
            <Button loading={pending} loadingLabel={t('Enviando')} onClick={submitInvitation}>
              Enviar invitación
            </Button>
          </>
        }
      >
        <TextField
          label={t('Correo electrónico')}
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

function AccountSettings({
  client,
  initialTheme,
  initialTimezone,
  initialNotifySecurityEmail,
  onTheme,
  onLocale,
}: {
  client: ApiClient;
  initialTheme: 'light' | 'dark' | 'system';
  initialTimezone: string;
  initialNotifySecurityEmail: boolean;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  onLocale: (locale: string) => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const [theme, setTheme] = useState<'light' | 'dark' | 'system'>(initialTheme);
  const [language, setLanguage] = useState(locale);
  const [timezone, setTimezone] = useState(initialTimezone);
  const [securityEmails, setSecurityEmails] = useState(initialNotifySecurityEmail);
  const [zones] = useState<string[]>(() => {
    const supported = (
      Intl as unknown as { supportedValuesOf?: (key: string) => string[] }
    ).supportedValuesOf?.('timeZone');
    const base =
      Array.isArray(supported) && supported.length > 0
        ? supported
        : ['UTC', 'Europe/Madrid', 'Europe/London', 'America/New_York', 'America/Los_Angeles'];
    return base.includes(initialTimezone) ? base : [initialTimezone, ...base];
  });
  const [pending, setPending] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changing, setChanging] = useState(false);

  useEffect(() => {
    setLanguage(locale);
  }, [locale]);

  async function save() {
    setPending(true);
    try {
      await client.setTheme(theme);
      await client.setLocale(language);
      await client.setTimezone(timezone);
      await client.setSecurityNotifications(securityEmails);
      onTheme(theme);
      onLocale(language);
      document.documentElement.dataset.theme =
        theme === 'system'
          ? window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark'
            : 'light'
          : theme;
      notify({ title: t('Preferencias guardadas'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo guardar'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  async function updatePassword() {
    setChanging(true);
    try {
      await client.changePassword(currentPassword, newPassword);
      notify({ title: t('Contraseña actualizada'), tone: 'success' });
      window.location.reload();
    } catch {
      notify({ title: t('No se pudo cambiar la contraseña'), tone: 'error' });
    } finally {
      setChanging(false);
    }
  }

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Mi cuenta')}
        description={t('Tema, idioma, zona horaria y avisos de tu cuenta.')}
      />
      <Stack gap={4}>
        <SelectField
          label={t('Tema')}
          value={theme}
          onChange={(event) =>
            setTheme(event.currentTarget.value as 'light' | 'dark' | 'system')
          }
        >
          <option value="system">{t('Sistema')}</option>
          <option value="light">{t('Claro')}</option>
          <option value="dark">{t('Oscuro')}</option>
        </SelectField>
        <SelectField
          label={t('Idioma')}
          value={language}
          onChange={(event) => setLanguage(event.currentTarget.value)}
        >
          {UI_LOCALES.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t('Zona horaria')}
          value={timezone}
          onChange={(event) => setTimezone(event.currentTarget.value)}
        >
          {zones.map((zone) => (
            <option key={zone} value={zone}>
              {zone}
            </option>
          ))}
        </SelectField>
        <Checkbox
          label={t('Avisarme por email de cambios de seguridad')}
          checked={securityEmails}
          onChange={(event) => setSecurityEmails(event.currentTarget.checked)}
        />
        <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
          {t('Guardar')}
        </Button>
      </Stack>

      <Stack gap={4}>
        <h2>{t('Cambiar contraseña')}</h2>
        <TextField
          label={t('Contraseña actual')}
          type="password"
          value={currentPassword}
          onChange={(event) => setCurrentPassword(event.currentTarget.value)}
        />
        <TextField
          label={t('Nueva contraseña')}
          type="password"
          hint={t('Mínimo 12 caracteres; no puede contener el correo ni el nombre.')}
          value={newPassword}
          onChange={(event) => setNewPassword(event.currentTarget.value)}
        />
        <Button loading={changing} loadingLabel={t('Guardando')} onClick={updatePassword}>
          {t('Cambiar contraseña')}
        </Button>
      </Stack>
    </Stack>
  );
}

function AdminUsers({
  client,
  currentIdentityId,
}: {
  client: ApiClient;
  currentIdentityId: string;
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
      setError(t('No se pudieron cargar los usuarios'));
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
      notify({ title: t('Estado actualizado'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo cambiar el estado'), tone: 'error' });
    }
  }

  async function remove(user: AdminUser) {
    try {
      await client.removeUser(user.id);
      setDetails(null);
      setMoving(null);
      setEditing(null);
      await load();
      notify({ title: t('Usuario eliminado'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo eliminar'), tone: 'error' });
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
      notify({ title: t('Usuario actualizado'), tone: 'success' });
    } catch (cause) {
      notify({
        title: t('No se pudo actualizar'),
        description: cause instanceof Error ? cause.message : t('Revisa los valores'),
        tone: 'error',
      });
    }
  }

  function startEditing(user: AdminUser) {
    setEditName(user.displayName);
    setEditLocale(user.locale.startsWith('en') ? 'en' : 'es');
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
      notify({ title: t('Usuario creado'), tone: 'success' });
    } catch (cause) {
      notify({
        title: t('No se pudo crear'),
        description: cause instanceof Error ? cause.message : t('Revisa los datos'),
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
      notify({ title: t('Usuario movido'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo mover'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<AdminUser>[] = [
    {
      key: 'displayName',
      header: t('Nombre'),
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
      header: t('Correo'),
      render: (user) => (
        <>
          {user.email || '—'}
          {user.emailVerified ? ' ✓' : ''}
        </>
      ),
    },
    {
      key: 'status',
      header: t('Estado'),
      render: (user) => (
        <Badge tone={user.status === 'active' ? 'success' : user.status === 'suspended' ? 'warning' : 'danger'}>
          {t(user.status === 'active' ? 'Activo' : user.status === 'suspended' ? 'Suspendido' : 'Eliminado')}
        </Badge>
      ),
    },
    { key: 'locale', header: t('Idioma') },
    { key: 'createdAt', header: t('Alta') },
    {
      key: 'memberships',
      header: t('Organizaciones'),
      render: (user) => user.memberships.map((membership) => membership.organizationName).join(', ') || '—',
    },
    {
      key: 'actions',
      header: t('Acciones'),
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
        title={t('Usuarios')}
        description={t('Ciclo de vida y pertenencia a organizaciones.')}
        actions={<Button onClick={() => setCreating(true)}>{t('Nuevo usuario')}</Button>}
      />
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <div className="neo-search">
          <TextField
            label={t('Buscar')}
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          <Button type="submit">{t('Buscar')}</Button>
        </div>
      </form>
      {error ? <Alert tone="error" title={t('Error')}>{error}</Alert> : null}
      <Table rows={users} columns={columns} getRowId={(user) => user.id} caption={t('Usuarios')} />
      <Dialog
        open={creating}
        title={t('Nuevo usuario')}
        closeLabel={t('Cerrar')}
        onClose={() => setCreating(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              Cancelar
            </Button>
            <Button onClick={createUser}>{t('Crear')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Nombre')}
            value={newName}
            onChange={(event) => setNewName(event.currentTarget.value)}
          />
          <TextField
            label={t('Correo electrónico')}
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
            label={t('Idioma')}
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
            label="Administrador de plataforma"
            checked={newIsAdmin}
            onChange={(event) => setNewIsAdmin(event.currentTarget.checked)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={details !== null}
        title={`Propiedades de ${details?.displayName ?? ''}`}
        closeLabel={t('Cerrar')}
        size="lg"
        onClose={() => setDetails(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDetails(null)}>
              Cerrar
            </Button>
            <Button onClick={() => details && startEditing(details)}>{t('Editar')}</Button>
          </>
        }
      >
        {details ? (
          <Stack gap={4}>
            <DescriptionList
              items={[
                { term: t('Identidad'), description: details.id },
                { term: t('Nombre'), description: details.displayName || '—' },
                { term: t('Correo'), description: details.email || '—' },
                {
                  term: t('Correo normalizado'),
                  description: details.emailNormalized || '—',
                },
                {
                  term: t('Correo verificado'),
                  description: details.emailVerified ? 'Sí' : 'No',
                },
                {
                  term: t('Estado'),
                  description:
                    t(
                      details.status === 'active'
                        ? 'Activo'
                        : details.status === 'suspended'
                          ? 'Suspendido'
                          : 'Eliminado',
                    ),
                },
                { term: t('Idioma'), description: details.locale },
                { term: t('Tema'), description: details.theme },
                {
                  term: t('Contraseña'),
                  description: details.hasPassword ? t('Configurada') : t('Sin contraseña'),
                },
                { term: t('Alta'), description: details.createdAt },
                { term: t('Última actualización'), description: details.updatedAt },
                {
                  term: t('Desactivado'),
                  description: details.deactivatedAt ?? '—',
                },
                {
                  term: t('Organizaciones'),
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
        closeLabel={t('Cerrar')}
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)}>
              Cancelar
            </Button>
            <Button onClick={saveProfile}>{t('Guardar')}</Button>
          </>
        }
      >
        <Stack gap={4}>
          <TextField
            label={t('Nombre')}
            value={editName}
            maxLength={200}
            onChange={(event) => setEditName(event.currentTarget.value)}
          />
          <SelectField
            label={t('Idioma')}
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
        closeLabel={t('Cerrar')}
        onClose={() => setMoving(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setMoving(null)}>
              Cancelar
            </Button>
            <Button loading={pending} loadingLabel={t('Moviendo')} onClick={move}>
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
  const { t } = useI18n();
  const { notify } = useToast();
  const [productName, setProductName] = useState(branding.productName);
  const [logoUrl, setLogoUrl] = useState(branding.logoUrl ?? '');
  const [pending, setPending] = useState(false);
  const [email, setEmail] = useState<EmailSettings | null>(null);
  const [emailPassword, setEmailPassword] = useState('');
  const [emailPending, setEmailPending] = useState(false);
  const [testing, setTesting] = useState(false);
  const [sections, setSections] = useState({ branding: false, email: false });
  const allOpen = sections.branding && sections.email;

  useEffect(() => {
    let active = true;
    client
      .getEmailSettings()
      .then((result) => active && setEmail(result))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  async function saveEmail() {
    if (!email) return;
    setEmailPending(true);
    try {
      await client.updateEmailSettings(email, emailPassword);
      setEmailPassword('');
      const refreshed = await client.getEmailSettings();
      setEmail(refreshed);
      notify({ title: t('Configuración de correo guardada'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo guardar el correo'), tone: 'error' });
    } finally {
      setEmailPending(false);
    }
  }

  async function testEmail() {
    setTesting(true);
    try {
      await client.testEmail();
      notify({ title: t('Correo de prueba enviado'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo enviar la prueba'), tone: 'error' });
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    setPending(true);
    try {
      const saved = await client.updateBranding({
        productName: productName.trim(),
        logoUrl: logoUrl.trim() === '' ? null : logoUrl.trim(),
      });
      onSaved(saved);
      notify({ title: t('Configuración guardada'), tone: 'success' });
    } catch (cause) {
      notify({
        title: t('No se pudo guardar'),
        description: cause instanceof Error ? cause.message : t('Revisa los valores'),
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Configuración')}
        description={t('Marca, correo y otras opciones del producto.')}
      />
      <Switch
        label={t('Mostrar todas las secciones')}
        hint={t('Desactivado solo se ven los apartados principales.')}
        checked={allOpen}
        onCheckedChange={(next) => setSections({ branding: next, email: next })}
      />
      <Disclosure
        title={t('Marca e identidad')}
        description={t('Nombre y logo del producto.')}
        open={sections.branding}
        onOpenChange={(next) => setSections((value) => ({ ...value, branding: next }))}
      >
        <Card>
          <Brand markSrc={logoUrl || undefined} productName={productName || 'NeoID'} />
        </Card>
        <Stack gap={4}>
          <TextField
            label={t('Nombre del producto')}
            value={productName}
            maxLength={40}
            onChange={(event) => setProductName(event.currentTarget.value)}
            hint={t('Se muestra en el login y en la cabecera.')}
          />
          <TextField
            label={t('URL del logo')}
            value={logoUrl}
            hint={t('https://… o una ruta del propio sitio. Déjalo vacío para usar la marca integrada.')}
            onChange={(event) => setLogoUrl(event.currentTarget.value)}
          />
          <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
            {t('Guardar')}
          </Button>
        </Stack>
      </Disclosure>

      <Disclosure
        title={t('Correo')}
        description={t('Envío de verificaciones, invitaciones y restablecimientos.')}
        open={sections.email}
        onOpenChange={(next) => setSections((value) => ({ ...value, email: next }))}
      >
        {email ? (
          <>
            <SelectField
              label={t('Modo')}
              value={email.mode}
              onChange={(event) =>
                setEmail({
                  ...email,
                  mode: event.currentTarget.value as EmailSettings['mode'],
                })
              }
            >
              <option value="discard">{t('Descartar (sin envío)')}</option>
              <option value="file">{t('Archivo local')}</option>
              <option value="smtp">SMTP</option>
            </SelectField>
            <TextField
              label={t('Servidor SMTP')}
              value={email.host}
              onChange={(event) => setEmail({ ...email, host: event.currentTarget.value })}
            />
            <TextField
              label={t('Puerto')}
              type="number"
              value={String(email.port)}
              onChange={(event) =>
                setEmail({ ...email, port: Number(event.currentTarget.value) })
              }
            />
            <TextField
              label={t('Usuario SMTP')}
              value={email.username}
              onChange={(event) => setEmail({ ...email, username: event.currentTarget.value })}
            />
            <TextField
              label={t('Contraseña SMTP')}
              type="password"
              value={emailPassword}
              hint={
                email.passwordConfigured
                  ? t('Ya hay una contraseña guardada; déjalo vacío para conservarla.')
                  : t('Sin contraseña guardada.')
              }
              onChange={(event) => setEmailPassword(event.currentTarget.value)}
            />
            <TextField
              label={t('Remitente')}
              type="email"
              value={email.from}
              onChange={(event) => setEmail({ ...email, from: event.currentTarget.value })}
            />
            <Checkbox
              label={t('Exigir TLS')}
              checked={email.tls}
              onChange={(event) => setEmail({ ...email, tls: event.currentTarget.checked })}
            />
            <Stack gap={2} direction="row">
              <Button loading={emailPending} loadingLabel={t('Guardando')} onClick={saveEmail}>
                {t('Guardar correo')}
              </Button>
              <Button
                variant="secondary"
                loading={testing}
                loadingLabel={t('Enviando')}
                onClick={testEmail}
              >
                {t('Enviar prueba')}
              </Button>
            </Stack>
          </>
        ) : (
          <LoadingState label={t('Cargando correo')} />
        )}
      </Disclosure>
    </Stack>
  );
}

export function App({ client }: { client: ApiClient }) {
  const [locale, setLocale] = useState('es');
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
    <I18nProvider locale={locale}>
      <ToastProvider regionLabel="Notificaciones" closeLabel="Cerrar notificación">
        <Gate
          client={client}
          branding={branding}
          onBranding={setBranding}
          onTheme={setTheme}
          onLocale={setLocale}
          theme={theme}
        />
      </ToastProvider>
    </I18nProvider>
  );
}
