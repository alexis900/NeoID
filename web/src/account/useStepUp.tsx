import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Dialog, Stack, TextField } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient } from '../api/types.js';

/**
 * Runs an administrative action behind a step-up prompt when the session is
 * not freshly elevated.
 */
export function useStepUp(
  client: ApiClient,
  mfaEnabled: boolean,
  initialFresh: boolean,
) {
  const { t } = useI18n();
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
    if (!mfaEnabled || fresh) {
      void next();
      return;
    }
    setAction(() => next);
    setCode('');
    setError(null);
    setOpen(true);
  }

  async function confirm() {
    setPending(true);
    setError(null);
    try {
      await client.stepUp(code.trim());
      freshUntil.current = Date.now() + 5 * 60 * 1000;
      setFresh(true);
      setOpen(false);
      const pendingAction = action;
      setAction(null);
      await pendingAction?.();
    } catch {
      setError(t('El código no es válido. Inténtalo de nuevo.'));
    } finally {
      setPending(false);
    }
  }

  const dialog = (
    <Dialog
      open={open}
      title={t('Confirma tu identidad')}
      closeLabel={t('Cerrar')}
      onClose={() => setOpen(false)}
      footer={
        <>
          <Button variant="secondary" onClick={() => setOpen(false)}>
            {t('Cancelar')}
          </Button>
          <Button loading={pending} loadingLabel={t('Verificando')} onClick={confirm}>
            {t('Verificar')}
          </Button>
        </>
      }
    >
      <Stack gap={3}>
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        <TextField
          label={t('Código de verificación')}
          hint={t('Código actual o uno de tus códigos de recuperación.')}
          inputMode="numeric"
          autoComplete="one-time-code"
          value={code}
          onChange={(event) => setCode(event.currentTarget.value)}
        />
      </Stack>
    </Dialog>
  );

  return { run, dialog };
}
