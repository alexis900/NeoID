import { useState } from 'react';
import { Alert, Button, Stack, TextField } from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import { getPasskey, passkeyErrorKey, webauthnAvailable } from './webauthn.js';
import type { ApiClient, Branding } from '../api/types.js';

/**
 * Shown when the active tenant requires a second factor the session has not
 * presented yet. Verifying rotates the session and refreshes the gate.
 */
export function MfaVerificationScreen({
  client,
  branding,
  mfaEnabled,
  passkeyEnabled,
  onVerified,
  onLogout,
}: {
  client: ApiClient;
  branding: Branding;
  mfaEnabled: boolean;
  passkeyEnabled: boolean;
  onVerified: () => void;
  onLogout: () => void;
}) {
  const { t } = useI18n();
  const canPasskey = passkeyEnabled && webauthnAvailable();
  const [useTotp, setUseTotp] = useState(!canPasskey);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submitTotp() {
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

  async function submitPasskey() {
    setPending(true);
    setError(null);
    try {
      const start = await client.startPasskeyStepUp();
      const credential = await getPasskey(start.publicKey);
      await client.finishPasskeyStepUp(start.challengeId, credential);
      onVerified();
    } catch (cause) {
      console.error('passkey step-up failed', cause);
      setError(t(passkeyErrorKey(cause, 'login')));
    } finally {
      setPending(false);
    }
  }

  const showTotp = mfaEnabled && (useTotp || !canPasskey);

  return (
    <main id="neo-main" className="neo-auth">
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{t('Verifica tu identidad')}</h1>
      <p>
        {t('La organización activa exige un segundo factor. Verifica con tu passkey o introduce el código de tu aplicación autenticadora.')}
      </p>
      <Stack gap={4}>
        {showTotp ? (
          <TextField
            label={t('Código de verificación')}
            hint={t('Código de 6 dígitos o uno de tus códigos de recuperación.')}
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
          />
        ) : null}
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        <Button
          loading={pending}
          loadingLabel={t('Verificando')}
          onClick={showTotp ? submitTotp : submitPasskey}
        >
          {showTotp ? t('Verificar') : t('Usar passkey')}
        </Button>
        {mfaEnabled && canPasskey && showTotp ? (
          <Button variant="secondary" onClick={() => setUseTotp(false)}>
            {t('Usar passkey')}
          </Button>
        ) : null}
        {mfaEnabled && canPasskey && !showTotp ? (
          <Button variant="secondary" onClick={() => setUseTotp(true)}>
            {t('Usar código de verificación')}
          </Button>
        ) : null}
        <Button variant="tertiary" onClick={onLogout}>
          {t('Cerrar sesión')}
        </Button>
      </Stack>
    </main>
  );
}
