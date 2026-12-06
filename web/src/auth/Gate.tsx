import { useEffect, useRef, useState } from 'react';
import { LoadingState } from '@neoui/react';
import { LoginScreen } from './LoginScreen.js';
import { MfaVerificationScreen } from './MfaVerificationScreen.js';
import { VerificationScreen } from './VerificationScreen.js';
import { InvitationAccept } from './InvitationAccept.js';
import { ConsentScreen } from './ConsentScreen.js';
import { OrganizationChoiceScreen } from './OrganizationChoiceScreen.js';
import { Shell } from '../layout/Shell.js';
import { useI18n } from '../i18n.js';
import type { ApiClient, AuthSession, Branding } from '../api/types.js';

function hashParam(name: string): string | null {
  if (typeof window === 'undefined') return null;
  const hash = window.location.hash.replace(/^#/, '');
  if (!hash) return null;
  return new URLSearchParams(hash).get(name);
}

function searchParam(name: string): string | null {
  if (typeof window === 'undefined') return null;
  return new URLSearchParams(window.location.search).get(name);
}

export function safeContinue(
  value: string | null,
  origin = typeof window === 'undefined'
    ? 'https://localhost'
    : window.location.origin,
): string | null {
  if (!value || !value.startsWith('/') || value.startsWith('//')) return null;
  const lower = value.toLowerCase();
  if (
    lower.includes('\\') ||
    lower.includes('%5c') ||
    lower.includes('%09') ||
    lower.includes('%00') ||
    lower.includes('%2e%2e') ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    return null;
  }
  try {
    const url = new URL(value, origin);
    if (url.origin !== origin) return null;
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (!url.pathname.startsWith('/') || url.pathname.startsWith('//')) return null;
    if (url.pathname.split('/').includes('..')) return null;
    if (url.username || url.password) return null;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return null;
  }
}

/**
 * Whether the console may hand control back to an OIDC client. Enrollment and
 * verification must finish first, or the browser loops back to a denied request.
 */
export function shouldContinueAfterAuth(
  session: Pick<
    AuthSession,
    'mfaEnrollmentRequired' | 'mfaVerificationRequired'
  > | null | undefined,
): boolean {
  if (!session) return false;
  return !session.mfaEnrollmentRequired && !session.mfaVerificationRequired;
}

function clearFragment() {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  url.hash = '';
  window.history.replaceState({}, '', url);
}

export function Gate({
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
  const { t } = useI18n();
  const [session, setSession] = useState<AuthSession | null | undefined>(undefined);
  const [inviteToken] = useState(() => hashParam('invite'));
  const [verifyToken, setVerifyToken] = useState(() => hashParam('verify'));
  const [resetToken, setResetToken] = useState(() => hashParam('reset'));
  const [verification, setVerification] = useState<'pending' | 'done' | 'error'>(
    'pending',
  );
  const [consentId] = useState(() => searchParam('consent'));
  const [continueUrl] = useState(() =>
    safeContinue(searchParam('continue')),
  );
  const [organizationRequired] = useState(
    () => searchParam('organization_required') === '1',
  );
  const verificationStarted = useRef(false);

  useEffect(() => {
    const unauthorized = () => setSession(null);
    window.addEventListener('neoid:unauthorized', unauthorized);
    return () => window.removeEventListener('neoid:unauthorized', unauthorized);
  }, []);

  useEffect(() => {
    if (!continueUrl || consentId || organizationRequired) return;
    if (!shouldContinueAfterAuth(session)) return;
    window.location.assign(continueUrl);
  }, [session, continueUrl, consentId, organizationRequired]);

  useEffect(() => {
    if (!inviteToken) return;
    clearFragment();
  }, [inviteToken]);

  useEffect(() => {
    if (!verifyToken) return;
    if (verificationStarted.current) return;
    verificationStarted.current = true;
    clearFragment();
    client
      .verifyEmail(verifyToken)
      .then(() => setVerification('done'))
      .catch(() => setVerification('error'));
  }, [client, verifyToken]);

  useEffect(() => {
    if (!resetToken) return;
    clearFragment();
  }, [resetToken]);

  function refreshSession() {
    client
      .currentSession()
      .then((result) => {
        setSession(result);
        if (result) {
          onTheme(result.theme);
          onLocale(result.locale.startsWith('en') ? 'en' : 'es');
        }
      })
      .catch(() => setSession(null));
  }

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

  if (session === undefined) return <LoadingState label={t('auth.checking-session')} />;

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
  if (session.mfaEnrollmentRequired) {
    return (
      <LoginScreen
        client={client}
        branding={branding}
        enrollmentRequired
        onTheme={onTheme}
        onAuthenticated={() => {
          client.currentSession().then(setSession).catch(() => setSession(null));
        }}
      />
    );
  }
  if (session.mfaVerificationRequired) {
    return (
      <MfaVerificationScreen
        client={client}
        branding={branding}
        mfaEnabled={session.mfaEnabled}
        passkeyEnabled={session.passkeyEnabled}
        onVerified={refreshSession}
        onLogout={async () => {
          await client.logout();
          setSession(null);
        }}
      />
    );
  }
  if (inviteToken) {
    return <InvitationAccept client={client} token={inviteToken} />;
  }
  if (organizationRequired && continueUrl) {
    return (
      <OrganizationChoiceScreen client={client} continueUrl={continueUrl} />
    );
  }
  if (consentId) {
    return <ConsentScreen client={client} requestId={consentId} />;
  }
  if (continueUrl) return <LoadingState label={t('auth.continuing')} />;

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
      mfaEnabled={session.mfaEnabled}
      passkeyEnabled={session.passkeyEnabled}
      stepUpFresh={session.stepUpFresh}
      onSessionChange={refreshSession}
    />
  );
}
