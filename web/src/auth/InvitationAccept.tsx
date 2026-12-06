import { useEffect, useState } from 'react';
import { Alert, Button, LoadingState, Stack, useToast } from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import type { ApiClient } from '../api/types.js';

export function InvitationAccept({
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
      .catch(() => active && setError(t('auth.the-invitation-is-invalid-or-expired')));
    return () => {
      active = false;
    };
  }, [client, t, token]);

  async function accept() {
    setPending(true);
    try {
      await client.acceptInvitation(token);
      notify({ title: t('auth.invitation-accepted'), tone: 'success' });
      window.history.replaceState({}, '', window.location.pathname);
      window.location.reload();
    } catch {
      notify({ title: t('app.could-not-accept-the-invitation'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  return (
    <main id="neo-main" className="neo-auth">
      <Brand />
      <h1>{t('auth.accept-invitation')}</h1>
      {error ? <Alert tone="error" title={t('common.error')}>{error}</Alert> : null}
      {info ? (
        <Stack gap={4}>
          <p>
            {t('auth.you-have-been-invited-to')} <strong>{info.organizationName}</strong>{' '}
            {t('auth.with-the-email')} <strong>{info.email}</strong>.
          </p>
          <Button loading={pending} loadingLabel={t('auth.accepting')} onClick={accept}>
            {t('auth.accept-invitation')}
          </Button>
        </Stack>
      ) : error ? null : (
        <LoadingState label={t('auth.loading-invitation')} />
      )}
    </main>
  );
}
