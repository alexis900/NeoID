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
          setError(t('No se pudieron cargar las passkeys.'));
        }
      });
    return () => {
      active = false;
    };
  }, [client, t]);

  async function register() {
    if (name.trim() === '' || password === '') {
      setError(t('Escribe un nombre y tu contraseña actual.'));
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
      notify({ title: t('Passkey registrada'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('Tu sesión necesita un código de verificación. Introdúcelo y vuelve a intentarlo.'),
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
      notify({ title: t('Sesión elevada'), tone: 'success' });
    } catch (cause) {
      console.error('passkey step-up failed', cause);
      setError(t(passkeyErrorKey(cause, 'login')));
    } finally {
      setPending(false);
    }
  }

  async function rename() {
    if (!renameTarget || renameName.trim() === '' || renamePassword === '') {
      setError(t('Escribe un nombre y tu contraseña actual.'));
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
      notify({ title: t('Passkey renombrada'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('Tu sesión necesita un código de verificación. Introdúcelo y vuelve a intentarlo.'),
        );
      } else {
        setError(t('No se pudo renombrar la passkey.'));
      }
    } finally {
      setPending(false);
    }
  }

  async function remove() {
    if (!deleteTarget || deletePassword === '') {
      setError(t('Escribe tu contraseña actual.'));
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
      notify({ title: t('Passkey eliminada'), tone: 'success' });
    } catch (cause) {
      if (cause instanceof StepUpRequiredError) {
        setStepUpRequired(true);
        setError(
          t('Tu sesión necesita un código de verificación. Introdúcelo y vuelve a intentarlo.'),
        );
      } else {
        setError(t('No se pudo eliminar la passkey.'));
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <>
      <Stack gap={4}>
        <h2>{t('Passkeys')}</h2>
        <p>
          {t('Añade una passkey para iniciar sesión con la biometría o el desbloqueo de tu dispositivo.')}
        </p>
        {!webauthnAvailable() ? (
          <Alert tone="info" title={t('Passkeys no disponibles')}>
            {t('Tu navegador no admite passkeys.')}
          </Alert>
        ) : null}
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        {passkeys === undefined ? <LoadingState label={t('Cargando passkeys')} /> : null}
        {passkeys === null ? (
          <Alert tone="error" title={t('Error')}>
            {t('No se pudieron cargar las passkeys.')}
          </Alert>
        ) : null}
        {passkeys?.length === 0 ? <p>{t('No tienes passkeys registradas.')}</p> : null}
        {passkeys?.map((passkey) => (
          <Stack key={passkey.id} gap={2}>
            <strong>{passkey.name}</strong>
            <p>
              {t('Creada')}: {passkey.createdAt}
              {passkey.lastUsedAt
                ? ` · ${t('Último uso')}: ${passkey.lastUsedAt}`
                : ` · ${t('Último uso')}: ${t('Nunca')}`}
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
                {t('Renombrar passkey')}
              </Button>
              <Button
                variant="danger"
                onClick={() => {
                  setDeleteTarget(passkey);
                  setDeletePassword('');
                  setError(null);
                }}
              >
                {t('Eliminar passkey')}
              </Button>
            </Stack>
          </Stack>
        ))}
        {webauthnAvailable() ? (
          <Stack gap={3}>
            <h3>{t('Añadir passkey')}</h3>
            <TextField
              label={t('Nombre de la passkey')}
              hint={t('Por ejemplo, «Móvil» o «Portátil».')}
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
            />
            <TextField
              label={t('Contraseña actual')}
              hint={t('La necesitas para confirmar la inscripción.')}
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
            {stepUpRequired ? (
              <>
                <TextField
                  label={t('Código de verificación')}
                  hint={t('Código actual de tu aplicación autenticadora.')}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={stepUpCode}
                  onChange={(event) => setStepUpCode(event.currentTarget.value)}
                />
                {passkeys && passkeys.length > 0 && webauthnAvailable() ? (
                  <Button
                    variant="secondary"
                    loading={pending}
                    loadingLabel={t('Verificando')}
                    onClick={elevateWithPasskey}
                  >
                    {t('Usar passkey')}
                  </Button>
                ) : null}
              </>
            ) : null}
            <Button loading={pending} loadingLabel={t('Preparando')} onClick={register}>
              {t('Añadir passkey')}
            </Button>
          </Stack>
        ) : null}
      </Stack>

      <Dialog
        open={renameTarget !== null}
        title={t('Renombrar passkey')}
        closeLabel={t('Cerrar')}
        onClose={() => setRenameTarget(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRenameTarget(null)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Guardando')} onClick={rename}>
              {t('Guardar nombre')}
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
            label={t('Nombre de la passkey')}
            value={renameName}
            onChange={(event) => setRenameName(event.currentTarget.value)}
          />
          <TextField
            label={t('Contraseña actual')}
            type="password"
            autoComplete="current-password"
            value={renamePassword}
            onChange={(event) => setRenamePassword(event.currentTarget.value)}
          />
        </Stack>
      </Dialog>

      <Dialog
        open={deleteTarget !== null}
        title={t('Eliminar passkey')}
        closeLabel={t('Cerrar')}
        onClose={() => setDeleteTarget(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDeleteTarget(null)}>
              {t('Cancelar')}
            </Button>
            <Button
              variant="danger"
              loading={pending}
              loadingLabel={t('Eliminando')}
              onClick={remove}
            >
              {t('Eliminar passkey')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          <Alert tone="warning" title={t('Eliminar passkey')}>
            {t('Esta passkey dejará de servir para iniciar sesión.')}
          </Alert>
          {error ? (
            <Alert tone="error" title={t('Error')}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label={t('Contraseña actual')}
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
