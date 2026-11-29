import { useState } from 'react';
import { Alert, Button, Stack, TextField } from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import type { ApiClient, Branding } from '../api/types.js';

/**
 * Shown when the active tenant requires a second factor the session has not
 * presented yet. Verifying rotates the session and refreshes the gate.
 */
export function MfaVerificationScreen({
  client,
  branding,
  onVerified,
  onLogout,
}: {
  client: ApiClient;
  branding: Branding;
  onVerified: () => void;
  onLogout: () => void;
}) {
  const { t } = useI18n();
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit() {
    setPending(true);
    setError(null);
    try {
      await client.stepUp(code.trim());
      setCode('');
      onVerified();
    } catch {
      setError(t('El código no es válido. Inténtalo de nuevo.'));
    } finally {
      setPending(false);
    }
  }

  return (
    <main id="neo-main" className="neo-auth">
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{t('Verifica tu identidad')}</h1>
      <p>
        {t('La organización activa exige un segundo factor. Introduce el código de tu aplicación autenticadora.')}
      </p>
      <Stack gap={4}>
        <TextField
          label={t('Código de verificación')}
          hint={t('Código de 6 dígitos o uno de tus códigos de recuperación.')}
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(event) => setCode(event.currentTarget.value)}
        />
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        <Button loading={pending} loadingLabel={t('Verificando')} onClick={submit}>
          {t('Verificar')}
        </Button>
        <Button variant="tertiary" onClick={onLogout}>
          {t('Cerrar sesión')}
        </Button>
      </Stack>
    </main>
  );
}
