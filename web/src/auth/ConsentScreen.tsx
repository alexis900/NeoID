import { useEffect, useState } from 'react';
import { Alert, Button, LoadingState, Stack } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient, ConsentInfo } from '../api/types.js';

// Values are i18n keys translated at render time.
const SCOPE_LABELS: Record<string, string> = {
  openid: 'Identificarte con tu cuenta de NeoID',
  profile: 'Ver tu nombre y preferencias',
  email: 'Ver tu dirección de correo',
  offline_access: 'Mantener el acceso cuando no estés conectado',
  'neoid.roles': 'Ver tus roles y grupos en la organización',
  'neoid.permissions': 'Ver tus permisos en la aplicación',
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
      .catch(() => active && setError(t('La solicitud ha caducado o no es válida.')));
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
      setError(t('No se pudo completar la autorización.'));
      setPending(false);
    }
  }

  if (error && !info) {
    return (
      <main id="neo-main" className="neo-auth">
        <Alert tone="error" title={t('No se pudo autorizar')}>
          {error}
        </Alert>
      </main>
    );
  }

  if (!info) return <LoadingState label={t('Cargando autorización')} />;

  return (
    <main id="neo-main" className="neo-auth">
      <Stack gap={4}>
        <div>
          <h1>{t('Autorizar acceso')}</h1>
          <p>
            {info.clientName} {t('quiere acceder a tu cuenta en')}{' '}
            {info.organizationName}.
          </p>
        </div>
        <Stack gap={2}>
          <strong>{t('Permisos solicitados')}</strong>
          <ul>
            {info.scopes.map((scope) => (
              <li key={scope}>
                {SCOPE_LABELS[scope] ? t(SCOPE_LABELS[scope]) : scope}
              </li>
            ))}
          </ul>
        </Stack>
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        <Stack direction="row" gap={3}>
          <Button onClick={() => void decide(true)} disabled={pending}>
            {t('Permitir')}
          </Button>
          <Button
            variant="secondary"
            onClick={() => void decide(false)}
            disabled={pending}
          >
            {t('Cancelar')}
          </Button>
        </Stack>
      </Stack>
    </main>
  );
}
