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
      setError(t('account.the-code-is-invalid-try-again'));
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
      <h1>{t('auth.verify-your-identity')}</h1>
      <p>
        {t('auth.the-active-organization-requires-a-second-factor')}
      </p>
      <Stack gap={4}>
        {showTotp ? (
          <TextField
            label={t('account.verification-code')}
            hint={t('auth.6-digit-code-or-one-of-your')}
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
          />
        ) : null}
        {error ? (
          <Alert tone="error" title={t('common.error')}>
            {error}
          </Alert>
        ) : null}
        <Button
          loading={pending}
          loadingLabel={t('account.verifying')}
          onClick={showTotp ? submitTotp : submitPasskey}
        >
          {showTotp ? t('auth.verify') : t('account.use-passkey')}
        </Button>
        {mfaEnabled && canPasskey && showTotp ? (
          <Button variant="secondary" onClick={() => setUseTotp(false)}>
            {t('account.use-passkey')}
          </Button>
        ) : null}
        {mfaEnabled && canPasskey && !showTotp ? (
          <Button variant="secondary" onClick={() => setUseTotp(true)}>
            {t('auth.use-verification-code')}
          </Button>
        ) : null}
        <Button variant="tertiary" onClick={onLogout}>
          {t('auth.sign-out')}
        </Button>
      </Stack>
    </main>
  );
}
