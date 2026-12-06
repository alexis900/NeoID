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
      setError(t('account.could-not-start-enrollment-try-again'));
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
          t('common.enrollment-completed-but-the-recovery-codes-could'),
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
      notify({ title: t('account.two-step-verification-enabled'), tone: 'success' });
    } catch {
      setError(t('account.invalid-code-check-the-code-in-your'));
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
      notify({ title: t('account.two-step-verification-disabled'), tone: 'success' });
    } catch {
      setError(t('account.could-not-disable-it-check-the-password'));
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
        setError(t('common.enrollment-completed-but-the-recovery-codes-could'));
      } else {
        setRecoveryCodes(codes);
      }
      try {
        onStatusChange(await client.mfaStatus());
      } catch {
        // Keep the one-time codes visible even if the status refresh fails.
      }
      notify({ title: t('account.codes-regenerated'), tone: 'success' });
    } catch {
      setError(
        t('account.could-not-regenerate-the-codes-check-the'),
      );
    } finally {
      setPending(false);
    }
  }

  return (
    <>
      <Stack gap={4}>
        <h2>{t('account.two-step-verification')}</h2>
        {status === undefined ? <LoadingState label={t('account.loading-two-step-verification')} /> : null}
        {status === null ? (
          <Alert tone="error" title={t('common.error')}>
            {t('account.could-not-load-two-step-verification')}
          </Alert>
        ) : null}
        {error ? (
          <Alert tone="error" title={t('common.error')}>
            {error}
          </Alert>
        ) : null}
        {status?.enabled ? (
          <Stack gap={3}>
            <Alert tone="success" title={t('account.enabled')}>
              {t('account.a-code-will-be-requested-at-sign')}
            </Alert>
            <p>
              {t('account.available-recovery-codes')}{' '}
              <strong>{status.recoveryRemaining}</strong>
            </p>
            <TextField
              label={t('account.verification-code')}
              hint={t('account.current-code-or-one-of-your-recovery')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={verificationCode}
              onChange={(event) => setVerificationCode(event.currentTarget.value)}
            />
            <TextField
              label={t('account.current-password')}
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
              {t('account.regenerate-recovery-codes')}
            </Button>
            <Button
              variant="danger"
              loading={pending}
              loadingLabel={t('account.disabling')}
              onClick={disableMfa}
            >
              {t('account.disable-two-step-verification')}
            </Button>
          </Stack>
        ) : status ? (
          <Stack gap={3}>
            <p>
              {t('account.add-a-second-factor-with-a-totp')}
            </p>
            <TextField
              label={t('account.current-password')}
              hint={t('mfa.enrollment-code-hint')}
              type="password"
              autoComplete="current-password"
              required
              value={enrollPassword}
              onChange={(event) => setEnrollPassword(event.currentTarget.value)}
            />
            <Button loading={pending} loadingLabel={t('account.preparing')} onClick={startEnrollment}>
              {t('account.enable-two-step-verification')}
            </Button>
          </Stack>
        ) : null}
        {recoveryCodes ? (
          <RecoveryCodesPanel
            codes={recoveryCodes}
            confirmLabel={t('common.i-have-saved-the-codes')}
            onConfirm={() => setRecoveryCodes(null)}
          />
        ) : null}
      </Stack>

      <Dialog
        open={enrollment !== null}
        title={t('account.enable-two-step-verification')}
        closeLabel={t('common.close')}
        onClose={() => setEnrollment(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEnrollment(null)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('account.checking')} onClick={confirmEnrollment}>
              {t('account.confirm-code')}
            </Button>
          </>
        }
      >
        {enrollment ? (
          <Stack gap={4}>
            <p>{t('account.scan-the-qr-code-with-your-authenticator')}</p>
            {enrollment.qrDataUri ? (
              <img
                src={enrollment.qrDataUri}
                alt={t('account.enrollment-qr-code')}
                width={192}
                height={192}
              />
            ) : null}
            <p>
              {t('account.or-enter-this-secret')} <code>{enrollment.secret}</code>
            </p>
            <TextField
              label={t('account.verification-code')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={enrollCode}
              onChange={(event) => setEnrollCode(event.currentTarget.value)}
            />
            {error ? (
              <Alert tone="error" title={t('common.error')}>
                {error}
              </Alert>
            ) : null}
          </Stack>
        ) : null}
      </Dialog>

      <Dialog
        open={regenerateOpen}
        title={t('account.regenerate-recovery-codes')}
        closeLabel={t('common.close')}
        onClose={() => setRegenerateOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRegenerateOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button loading={pending} loadingLabel={t('account.verifying')} onClick={regenerateRecoveryCodes}>
              {t('account.regenerate')}
            </Button>
          </>
        }
      >
        <Stack gap={3}>
          <Alert tone="warning" title={t('app.save-them-now')}>
            {t('account.the-previous-codes-will-stop-working')}
          </Alert>
          {error ? (
            <Alert tone="error" title={t('common.error')}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label={t('account.verification-code')}
            hint={t('account.current-code-or-one-of-your-recovery')}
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
