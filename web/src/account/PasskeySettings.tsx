import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  LoadingState,
  Stack,
  TextField,
  useToast,
} from '@neoui/react';
import { useI18n } from '../i18n.js';
import {
  createPasskey,
  getPasskey,
  passkeyErrorKey,
  webauthnAvailable,
} from '../auth/webauthn.js';
import { StepUpRequiredError } from '../api/http.js';
import type { ApiClient, Passkey } from '../api/types.js';

/** Passkey registration, rename and removal for the current account. */
export function PasskeySettings({ client }: { client: ApiClient }) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [passkeys, setPasskeys] = useState<Passkey[] | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [pending, setPending] = useState(false);
  const [stepUpRequired, setStepUpRequired] = useState(false);
  const [stepUpCode, setStepUpCode] = useState('');
  const [renameTarget, setRenameTarget] = useState<Passkey | null>(null);
  const [renameName, setRenameName] = useState('');
  const [renamePassword, setRenamePassword] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<Passkey | null>(null);
  const [deletePassword, setDeletePassword] = useState('');

  useEffect(() => {
    let active = true;
    client
      .listPasskeys()
      .then((items) => active && setPasskeys(items))
      .catch(() => {
        if (active) {
          setPasskeys(null);
          setError(t('account.could-not-load-passkeys'));
        }
      });
    return () => {
      active = false;
    };
  }, [client, t]);

  async function register() {
    if (name.trim() === '' || password === '') {
      setError(t('account.enter-a-name-and-your-current-password'));
      return;
    }
    setPending(true);
    setError(null);
    try {
      if (stepUpCode.trim() !== '') {
        await client.stepUp(stepUpCode.trim());
        setStepUpCode('');
      }
      const start = await client.startPasskeyRegistration(password);
      const credential = await createPasskey(start.publicKey);
      const passkey = await client.finishPasskeyRegistration(
        start.challengeId,
        name.trim(),
        credential,
      );
      setPasskeys((current) => [...(current ?? []), passkey]);
      setName('');
      setPassword('');
      setStepUpRequired(false);
      notify({ title: t('account.passkey-registered'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('mfa.verification-code-required'),
        );
      } else {
        console.error('passkey registration failed', cause);
        setError(t(passkeyErrorKey(cause, 'register')));
      }
    } finally {
      setPending(false);
    }
  }

  async function elevateWithPasskey() {
    setPending(true);
    setError(null);
    try {
      const start = await client.startPasskeyStepUp();
      const credential = await getPasskey(start.publicKey);
      await client.finishPasskeyStepUp(start.challengeId, credential);
      setStepUpRequired(false);
      notify({ title: t('account.session-elevated'), tone: 'success' });
    } catch (cause) {
      console.error('passkey step-up failed', cause);
      setError(t(passkeyErrorKey(cause, 'login')));
    } finally {
      setPending(false);
    }
  }

  async function rename() {
    if (!renameTarget || renameName.trim() === '' || renamePassword === '') {
      setError(t('account.enter-a-name-and-your-current-password'));
      return;
    }
    setPending(true);
    setError(null);
    try {
      const updated = await client.renamePasskey(
        renameTarget.id,
        renameName.trim(),
        renamePassword,
      );
      setPasskeys((current) =>
        (current ?? []).map((passkey) =>
          passkey.id === updated.id ? updated : passkey,
        ),
      );
      setRenameTarget(null);
      setRenameName('');
      setRenamePassword('');
      notify({ title: t('account.passkey-renamed'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('mfa.verification-code-required'),
        );
      } else {
        setError(t('account.could-not-rename-the-passkey'));
      }
    } finally {
      setPending(false);
    }
  }

  async function remove() {
    if (!deleteTarget || deletePassword === '') {
      setError(t('account.enter-your-current-password'));
      return;
    }
    setPending(true);
    setError(null);
    try {
      await client.deletePasskey(deleteTarget.id, deletePassword);
      setPasskeys((current) =>
        (current ?? []).filter((passkey) => passkey.id !== deleteTarget.id),
      );
      setDeleteTarget(null);
      setDeletePassword('');
      notify({ title: t('account.passkey-removed'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('mfa.verification-code-required'),
        );
      } else {
        setError(t('account.could-not-remove-the-passkey'));
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <>
      <Stack gap={4}>
        <h2>{t('account.passkeys')}</h2>
        <p>
          {t('account.add-a-passkey-to-sign-in-with')}
        </p>
        {!webauthnAvailable() ? (
          <Alert tone="info" title={t('account.passkeys-unavailable')}>
            {t('account.your-browser-does-not-support-passkeys')}
          </Alert>
        ) : null}
        {error ? (
          <Alert tone="error" title={t('common.error')}>
            {error}
          </Alert>
        ) : null}
        {passkeys === undefined ? <LoadingState label={t('account.loading-passkeys')} /> : null}
        {passkeys === null ? (
          <Alert tone="error" title={t('common.error')}>
            {t('account.could-not-load-passkeys')}
          </Alert>
        ) : null}
        {passkeys?.length === 0 ? <p>{t('account.you-have-no-registered-passkeys')}</p> : null}
        {passkeys?.map((passkey) => (
          <Stack key={passkey.id} gap={2}>
            <strong>{passkey.name}</strong>
            <p>
              {t('account.created')}: {passkey.createdAt}
              {passkey.lastUsedAt
                ? ` · ${t('account.last-used')}: ${passkey.lastUsedAt}`
                : ` · ${t('account.last-used')}: ${t('account.never')}`}
            </p>
            <Stack gap={2}>
              <Button
                variant="secondary"
                onClick={() => {
                  setRenameTarget(passkey);
                  setRenameName(passkey.name);
                  setRenamePassword('');
                  setError(null);
                }}
              >
                {t('account.rename-passkey')}
              </Button>
              <Button
                variant="danger"
                onClick={() => {
                  setDeleteTarget(passkey);
                  setDeletePassword('');
                  setError(null);
                }}
              >
                {t('account.remove-passkey')}
              </Button>
            </Stack>
          </Stack>
        ))}
        {webauthnAvailable() ? (
          <Stack gap={3}>
            <h3>{t('account.add-passkey')}</h3>
            <TextField
              label={t('account.passkey-name')}
              hint={t('account.for-example-phone-or-laptop')}
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
            />
            <TextField
              label={t('account.current-password')}
              hint={t('mfa.enrollment-code-hint')}
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
            {stepUpRequired ? (
              <>
                <TextField
                  label={t('account.verification-code')}
                  hint={t('mfa.current-code-hint')}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={stepUpCode}
                  onChange={(event) => setStepUpCode(event.currentTarget.value)}
                />
                {passkeys && passkeys.length > 0 && webauthnAvailable() ? (
                  <Button
                    variant="secondary"
                    loading={pending}
                    loadingLabel={t('account.verifying')}
                    onClick={elevateWithPasskey}
                  >
                    {t('account.use-passkey')}
                  </Button>
                ) : null}
              </>
            ) : null}
            <Button loading={pending} loadingLabel={t('account.preparing')} onClick={register}>
              {t('account.add-passkey')}
            </Button>
          </Stack>
        ) : null}
      </Stack>

      <Dialog
        open={renameTarget !== null}
        title={t('account.rename-passkey')}
        closeLabel={t('common.close')}
        onClose={() => setRenameTarget(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRenameTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('common.saving')} onClick={rename}>
              {t('account.save-name')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          {error ? (
            <Alert tone="error" title={t('common.error')}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label={t('account.passkey-name')}
            value={renameName}
            onChange={(event) => setRenameName(event.currentTarget.value)}
          />
          <TextField
            label={t('account.current-password')}
            type="password"
            autoComplete="current-password"
            value={renamePassword}
            onChange={(event) => setRenamePassword(event.currentTarget.value)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={deleteTarget !== null}
        title={t('account.remove-passkey')}
        closeLabel={t('common.close')}
        onClose={() => setDeleteTarget(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDeleteTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              loading={pending}
              loadingLabel={t('account.removing')}
              onClick={remove}
            >
              {t('account.remove-passkey')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          <Alert tone="warning" title={t('account.remove-passkey')}>
            {t('account.this-passkey-will-stop-working-for-sign')}
          </Alert>
          {error ? (
            <Alert tone="error" title={t('common.error')}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label={t('account.current-password')}
            type="password"
            autoComplete="current-password"
            value={deletePassword}
            onChange={(event) => setDeletePassword(event.currentTarget.value)}
          />
        </Stack>
      </Dialog>
    </>
  );
}
