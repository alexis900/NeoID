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
import { RecoveryCodesPanel } from '../RecoveryCodes.js';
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
  const [enrollPassword, setEnrollPassword] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [regenerateOpen, setRegenerateOpen] = useState(false);
  const [regenerateCode, setRegenerateCode] = useState('');
  const [pending, setPending] = useState(false);

  async function startEnrollment() {
    setPending(true);
    setError(null);
    try {
      setEnrollment(await client.enrollMfa(enrollPassword));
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
      const codes = await client.confirmMfaEnrollment(
        enrollment.factorId,
        enrollCode.trim(),
        enrollPassword,
      );
      setEnrollment(null);
      setEnrollCode('');
      if (codes.length === 0 || codes.some((code) => code.trim() === '')) {
        setError(
          t('La activación se completó, pero no se pudieron mostrar los códigos de recuperación.'),
        );
      } else {
        setRecoveryCodes(codes);
      }
      try {
        onStatusChange(await client.mfaStatus());
      } catch {
        // The factor is already active; a status refresh failure must not hide
        // the one-time recovery codes.
      }
      notify({ title: t('Verificación en dos pasos activada'), tone: 'success' });
    } catch {
      setError(t('Código no válido. Revisa el código de tu aplicación autenticadora.'));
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
      setDisablePassword('');
      setVerificationCode('');
      // Disabling MFA revokes every session, including this one. Reflect the
      // new state locally; the next request will return to the login screen.
      onStatusChange({
        enabled: false,
        factorId: null,
        confirmedAt: null,
        recoveryRemaining: 0,
      });
      notify({ title: t('Verificación en dos pasos desactivada'), tone: 'success' });
    } catch {
      setError(t('No se pudo desactivar. Revisa la contraseña y el código.'));
    } finally {
      setPending(false);
    }
  }

  async function regenerateRecoveryCodes() {
    setPending(true);
    setError(null);
    try {
      await client.stepUp(regenerateCode.trim());
      const codes = await client.regenerateRecoveryCodes();
      setRegenerateOpen(false);
      setRegenerateCode('');
      if (codes.length === 0 || codes.some((code) => code.trim() === '')) {
        setError(t('La activación se completó, pero no se pudieron mostrar los códigos de recuperación.'));
      } else {
        setRecoveryCodes(codes);
      }
      try {
        onStatusChange(await client.mfaStatus());
      } catch {
        // Keep the one-time codes visible even if the status refresh fails.
      }
      notify({ title: t('Códigos regenerados'), tone: 'success' });
    } catch {
      setError(
        t('No se pudieron regenerar los códigos. Revisa el código e inténtalo de nuevo.'),
      );
    } finally {
      setPending(false);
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
              variant="secondary"
              onClick={() => {
                setRegenerateCode('');
                setError(null);
                setRegenerateOpen(true);
              }}
            >
              {t('Regenerar códigos de recuperación')}
            </Button>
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
            <TextField
              label={t('Contraseña actual')}
              hint={t('La necesitas para confirmar la inscripción.')}
              type="password"
              autoComplete="current-password"
              required
              value={enrollPassword}
              onChange={(event) => setEnrollPassword(event.currentTarget.value)}
            />
            <Button loading={pending} loadingLabel={t('Preparando')} onClick={startEnrollment}>
              {t('Activar verificación en dos pasos')}
            </Button>
          </Stack>
        ) : null}
        {recoveryCodes ? (
          <RecoveryCodesPanel
            codes={recoveryCodes}
            confirmLabel={t('He guardado los códigos')}
            onConfirm={() => setRecoveryCodes(null)}
          />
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
        open={regenerateOpen}
        title={t('Regenerar códigos de recuperación')}
        closeLabel={t('Cerrar')}
        onClose={() => setRegenerateOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRegenerateOpen(false)}>
              {t('Cancelar')}
            </Button>
            <Button loading={pending} loadingLabel={t('Verificando')} onClick={regenerateRecoveryCodes}>
              {t('Regenerar')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          <Alert tone="warning" title={t('Guárdalos ahora')}>
            {t('Se invalidarán los códigos anteriores.')}
          </Alert>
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
            value={regenerateCode}
            onChange={(event) => setRegenerateCode(event.currentTarget.value)}
          />
        </Stack>
      </Dialog>

    </>
  );
}
