import { useEffect, useState } from 'react';
import { Alert, Button, LoadingState, Stack } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient, ConsentInfo } from '../api/types.js';

// Values are i18n keys translated at render time.
const SCOPE_LABELS: Record<string, string> = {
  openid: 'auth.identify-you-with-your-neoid-account',
  profile: 'auth.see-your-name-and-preferences',
  email: 'auth.see-your-email-address',
  offline_access: 'auth.keep-access-while-you-are-signed-out',
  'neoid.roles': 'auth.see-your-roles-and-groups-in-the',
  'neoid.permissions': 'auth.see-your-permissions-in-the-application',
};

/** Consent screen for an OAuth authorization request. */
export function ConsentScreen({
  client,
  requestId,
}: {
  client: ApiClient;
  requestId: string;
}) {
  const { t } = useI18n();
  const [info, setInfo] = useState<ConsentInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let active = true;
    client
      .consentInfo(requestId)
      .then((result) => active && setInfo(result))
      .catch(() => active && setError(t('auth.the-request-expired-or-is-invalid')));
    return () => {
      active = false;
    };
  }, [client, requestId, t]);

  async function decide(allow: boolean) {
    setPending(true);
    setError(null);
    try {
      const redirect = await client.consentDecision(requestId, allow);
      window.location.assign(redirect);
    } catch {
      setError(t('auth.could-not-complete-the-authorization'));
      setPending(false);
    }
  }

  if (error && !info) {
    return (
      <main id="neo-main" className="neo-auth">
        <Alert tone="error" title={t('auth.could-not-authorize')}>
          {error}
        </Alert>
      </main>
    );
  }

  if (!info) return <LoadingState label={t('auth.loading-authorization')} />;

  return (
    <main id="neo-main" className="neo-auth">
      <Stack gap={4}>
        <div>
          <h1>{t('auth.authorize-access')}</h1>
          <p>
            {info.clientName} {t('auth.wants-to-access-your-account-in')}{' '}
            {info.organizationName}.
          </p>
        </div>
        <Stack gap={2}>
          <strong>{t('auth.requested-permissions')}</strong>
          <ul>
            {info.scopes.map((scope) => (
              <li key={scope}>
                {SCOPE_LABELS[scope] ? t(SCOPE_LABELS[scope]) : scope}
              </li>
            ))}
          </ul>
        </Stack>
        {error ? (
          <Alert tone="error" title={t('common.error')}>
            {error}
          </Alert>
        ) : null}
        <Stack direction="row" gap={3}>
          <Button onClick={() => void decide(true)} disabled={pending}>
            {t('auth.allow')}
          </Button>
          <Button
            variant="secondary"
            onClick={() => void decide(false)}
            disabled={pending}
          >
            {t('common.cancel')}
          </Button>
        </Stack>
      </Stack>
    </main>
  );
}
