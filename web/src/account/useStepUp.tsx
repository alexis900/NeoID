import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Dialog, Stack, TextField } from '@neoui/react';
import { useI18n } from '../i18n.js';
import { getPasskey, passkeyErrorKey, webauthnAvailable } from '../auth/webauthn.js';
import type { ApiClient } from '../api/types.js';

/**
 * Runs an administrative action behind a step-up prompt when the session is
 * not freshly elevated. Passkeys are offered first; TOTP remains the fallback.
 */
export function useStepUp(
  client: ApiClient,
  mfaEnabled: boolean,
  passkeyEnabled: boolean,
  initialFresh: boolean,
) {
  const { t } = useI18n();
  const canPasskey = passkeyEnabled && webauthnAvailable();
  const [open, setOpen] = useState(false);
  const [code, setCode] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fresh, setFresh] = useState(initialFresh);
  const freshUntil = useRef(initialFresh ? Date.now() + 5 * 60 * 1000 : 0);
  const [action, setAction] = useState<(() => Promise<void>) | null>(null);

  useEffect(() => {
    if (initialFresh) {
      freshUntil.current = Math.max(freshUntil.current, Date.now() + 5 * 60 * 1000);
    }
    setFresh(Date.now() < freshUntil.current);
  }, [initialFresh]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setFresh(Date.now() < freshUntil.current);
    }, 15_000);
    return () => window.clearInterval(timer);
  }, []);

  function run(next: () => Promise<void>) {
    if ((!mfaEnabled && !passkeyEnabled) || fresh) {
      void next();
      return;
    }
    setAction(() => next);
    setCode('');
    setError(null);
    setOpen(true);
  }

  async function complete() {
    freshUntil.current = Date.now() + 5 * 60 * 1000;
    setFresh(true);
    setOpen(false);
    const pendingAction = action;
    setAction(null);
    await pendingAction?.();
  }

  async function confirmTotp() {
    setPending(true);
    setError(null);
    try {
      await client.stepUp(code.trim());
      await complete();
    } catch {
      setError(t('account.the-code-is-invalid-try-again'));
    } finally {
      setPending(false);
    }
  }

  async function confirmPasskey() {
    setPending(true);
    setError(null);
    try {
      const start = await client.startPasskeyStepUp();
      const credential = await getPasskey(start.publicKey);
      await client.finishPasskeyStepUp(start.challengeId, credential);
      await complete();
    } catch (cause) {
      console.error('passkey step-up failed', cause);
      setError(t(passkeyErrorKey(cause, 'login')));
    } finally {
      setPending(false);
    }
  }

  const dialog = (
    <Dialog
      open={open}
      title={t('account.confirm-your-identity')}
      closeLabel={t('common.close')}
      onClose={() => setOpen(false)}
      footer={
        <>
          <Button variant="secondary" onClick={() => setOpen(false)}>
            {t('common.cancel')}
          </Button>
          {mfaEnabled ? (
            <Button loading={pending} loadingLabel={t('account.verifying')} onClick={confirmTotp}>
              {t('auth.verify')}
            </Button>
          ) : null}
        </>
      }
    >
      <Stack gap={3}>
        {error ? (
          <Alert tone="error" title={t('common.error')}>
            {error}
          </Alert>
        ) : null}
        {canPasskey ? (
          <Button
            variant={mfaEnabled ? 'secondary' : 'primary'}
            loading={pending}
            loadingLabel={t('account.verifying')}
            onClick={confirmPasskey}
          >
            {t('account.use-passkey')}
          </Button>
        ) : null}
        {mfaEnabled ? (
          <TextField
            label={t('account.verification-code')}
            hint={t('account.current-code-or-one-of-your-recovery')}
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
          />
        ) : null}
      </Stack>
    </Dialog>
  );

  return { run, dialog };
}
