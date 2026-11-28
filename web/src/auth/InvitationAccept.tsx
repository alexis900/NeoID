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
