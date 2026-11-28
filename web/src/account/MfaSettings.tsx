import { useState } from 'react';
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
import type { ApiClient, MfaEnrollment, MfaStatus } from '../api/types.js';

/** TOTP status, enrollment, recovery codes and disablement. */
export function MfaSettings({
  client,
  status,
  onStatusChange,
}: {
  client: ApiClient;
  status: MfaStatus | null | undefined;
  onStatusChange: (status: MfaStatus) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [error, setError] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [enrollCode, setEnrollCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [pending, setPending] = useState(false);

  async function startEnrollment() {
    setPending(true);
    setError(null);
    try {
      setEnrollment(await client.enrollMfa());
    } catch {
      setError(t('No se pudo iniciar la activación. Inténtalo de nuevo.'));
    } finally {
      setPending(false);
    }
  }

  async function confirmEnrollment() {
    if (!enrollment) return;
    setPending(true);
    setError(null);
    try {
      const codes = await client.confirmMfaEnrollment(enrollment.factorId, enrollCode.trim());
      setRecoveryCodes(codes);
      setEnrollment(null);
      setEnrollCode('');
      onStatusChange(await client.mfaStatus());
      notify({ title: t('Verificación en dos pasos activada'), tone: 'success' });
    } catch {
      setError(t('El código no es válido. Inténtalo de nuevo.'));
    } finally {
      setPending(false);
    }
  }

  async function disableMfa() {
    setPending(true);
    setError(null);
    try {
      await client.stepUp(verificationCode.trim());
      await client.disableMfa(disablePassword);
      onStatusChange(await client.mfaStatus());
      setDisablePassword('');
      setVerificationCode('');
      notify({ title: t('Verificación en dos pasos desactivada'), tone: 'success' });
    } catch {
      setError(t('No se pudo desactivar. Revisa la contraseña y el código.'));
    } finally {
      setPending(false);
    }
  }

  async function copyRecoveryCodes() {
    if (!recoveryCodes) return;
    try {
      await navigator.clipboard.writeText(recoveryCodes.join('\n'));
      notify({ title: t('Códigos copiados'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudieron copiar los códigos'), tone: 'error' });
    }
  }

  return (
    <>
      <Stack gap={4}>
        <h2>{t('Verificación en dos pasos')}</h2>
        {status === undefined ? <LoadingState label={t('Cargando verificación')} /> : null}
        {status === null ? (
          <Alert tone="error" title={t('Error')}>
            {t('No se pudo cargar la verificación en dos pasos.')}
          </Alert>
        ) : null}
        {error ? (
          <Alert tone="error" title={t('Error')}>
            {error}
          </Alert>
        ) : null}
        {status?.enabled ? (
          <Stack gap={3}>
            <Alert tone="success" title={t('Activa')}>
              {t('Se pedirá un código al iniciar sesión y antes de operaciones sensibles.')}
            </Alert>
            <p>
              {t('Códigos de recuperación disponibles:')}{' '}
              <strong>{status.recoveryRemaining}</strong>
            </p>
            <TextField
              label={t('Código de verificación')}
              hint={t('Código actual o uno de tus códigos de recuperación.')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={verificationCode}
              onChange={(event) => setVerificationCode(event.currentTarget.value)}
            />
            <TextField
              label={t('Contraseña actual')}
              type="password"
              value={disablePassword}
              onChange={(event) => setDisablePassword(event.currentTarget.value)}
            />
            <Button
              variant="danger"
              loading={pending}
              loadingLabel={t('Desactivando')}
              onClick={disableMfa}
            >
              {t('Desactivar verificación en dos pasos')}
            </Button>
          </Stack>
        ) : status ? (
          <Stack gap={3}>
            <p>
              {t('Añade un segundo factor con una aplicación autenticadora compatible con TOTP.')}
            </p>
            <Button loading={pending} loadingLabel={t('Preparando')} onClick={startEnrollment}>
              {t('Activar verificación en dos pasos')}
            </Button>
          </Stack>
        ) : null}
      </Stack>

      <Dialog
        open={enrollment !== null}
        title={t('Activar verificación en dos pasos')}
        closeLabel={t('Cerrar')}
        onClose={() => setEnrollment(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEnrollment(null)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Comprobando')} onClick={confirmEnrollment}>
              {t('Confirmar código')}
            </Button>
          </>
        }
      >
        {enrollment ? (
          <Stack gap={4}>
            <p>{t('Escanea el código QR con tu aplicación autenticadora.')}</p>
            {enrollment.qrDataUri ? (
              <img
                src={enrollment.qrDataUri}
                alt={t('Código QR de activación')}
                width={192}
                height={192}
              />
            ) : null}
            <p>
              {t('O introduce este secreto:')} <code>{enrollment.secret}</code>
            </p>
            <TextField
              label={t('Código de verificación')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={enrollCode}
              onChange={(event) => setEnrollCode(event.currentTarget.value)}
            />
            {error ? (
              <Alert tone="error" title={t('Error')}>
                {error}
              </Alert>
            ) : null}
          </Stack>
        ) : null}
      </Dialog>

      <Dialog
        open={recoveryCodes !== null}
        title={t('Códigos de recuperación')}
        closeLabel={t('Cerrar')}
        onClose={() => setRecoveryCodes(null)}
        footer={
          <>
            <Button variant="secondary" onClick={copyRecoveryCodes}>
              {t('Copiar')}
            </Button>
            <Button onClick={() => setRecoveryCodes(null)}>
              {t('He guardado los códigos')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          <Alert tone="warning" title={t('Guárdalos ahora')}>
            {t('No se volverán a mostrar. Cada código sirve una sola vez.')}
          </Alert>
          <ul>
            {recoveryCodes?.map((code) => (
              <li key={code}>
                <code>{code}</code>
              </li>
            ))}
          </ul>
        </Stack>
      </Dialog>
    </>
  );
}
