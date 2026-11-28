import { useEffect, useRef, useState } from 'react';
import { LoadingState } from '@neoui/react';
import { LoginScreen } from './LoginScreen.js';
import { VerificationScreen } from './VerificationScreen.js';
import { InvitationAccept } from './InvitationAccept.js';
import { Shell } from '../layout/Shell.js';
import type { ApiClient, AuthSession, Branding } from '../api/types.js';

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
