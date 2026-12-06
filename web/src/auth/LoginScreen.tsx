import { useState } from 'react';
import {
  Alert,
  Button,
  IconButton,
  MoonIcon,
  Stack,
  SunIcon,
  TextField,
} from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import { RecoveryCodesPanel } from '../RecoveryCodes.js';
import {
  createPasskey,
  getPasskey,
  passkeyErrorKey,
  webauthnAvailable,
} from './webauthn.js';
import type { ApiClient, Branding, MfaEnrollment } from '../api/types.js';

export function LoginScreen({
  client,
  branding,
  onAuthenticated,
  onTheme,
  initialResetToken,
  enrollmentRequired: initialEnrollmentRequired = false,
}: {
  client: ApiClient;
  branding: Branding;
  onAuthenticated: () => void;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  initialResetToken?: string | null;
  enrollmentRequired?: boolean;
}) {
  const { t } = useI18n();
  const [mode, setMode] = useState<'login' | 'reset'>(
    initialResetToken ? 'reset' : 'login',
  );
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState(initialResetToken ?? '');
  const [challenge, setChallenge] = useState<string | null>(null);
  const [methods, setMethods] = useState<string[]>([]);
  const [useTotp, setUseTotp] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [passkeyName, setPasskeyName] = useState('');
  const [enrollmentRequired, setEnrollmentRequired] = useState(
    initialEnrollmentRequired,
  );
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [enrollCode, setEnrollCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [codesMissing, setCodesMissing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit() {
    setPending(true);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'login') {
        if (enrollment) {
          const codes = await client.confirmMfaEnrollment(
            enrollment.factorId,
            enrollCode.trim(),
            password,
          );
          setEnrollment(null);
          setEnrollCode('');
          if (codes.length === 0 || codes.some((code) => code.trim() === '')) {
            setCodesMissing(true);
          } else {
            setRecoveryCodes(codes);
          }
        } else if (challenge) {
          await client.verifyMfa(challenge, mfaCode.trim());
          onAuthenticated();
        } else {
          const result = await client.login(email.trim(), password);
          if (result.mfaEnrollmentRequired) {
            setEnrollmentRequired(true);
            setNotice(
              t('auth.your-organization-requires-a-second-factor-set'),
            );
          } else if (result.mfaRequired && result.challenge) {
            const available = result.methods ?? ['totp'];
            const canPasskey = available.includes('webauthn') && webauthnAvailable();
            setChallenge(result.challenge);
            setMethods(available);
            setUseTotp(!canPasskey);
            setPassword('');
            setNotice(
              available.includes('webauthn')
                ? t('auth.use-your-passkey-to-complete-verification')
                : t('auth.enter-the-code-from-your-authenticator-app'),
            );
          } else {
            onAuthenticated();
          }
        }
      } else if (token.trim() === '') {
        await client.requestPasswordReset(email.trim());
        setNotice(t('auth.if-the-account-exists-you-will-receive'));
      } else {
        await client.confirmPasswordReset(token.trim(), password);
        setNotice(t('auth.password-updated-you-can-sign-in-now'));
        setToken('');
        setMode('login');
      }
    } catch {
      if (enrollment) {
        const status = await client.mfaStatus().catch(() => null);
        if (status?.enabled) {
          setEnrollment(null);
          setCodesMissing(true);
        } else {
          setError(t('account.invalid-code-check-the-code-in-your'));
        }
      } else {
        setError(
          challenge
            ? t('auth.the-code-is-invalid-or-has-expired')
            : t('auth.the-operation-could-not-be-completed-check'),
        );
      }
    } finally {
      setPending(false);
    }
  }

  async function startEnrollment() {
    setPending(true);
    setError(null);
    try {
      setEnrollment(await client.enrollMfa(password));
    } catch {
      setError(t('auth.could-not-start-enrollment-try-again'));
    } finally {
      setPending(false);
    }
  }

  async function usePasskey() {
    if (!challenge) return;
    setPending(true);
    setError(null);
    try {
      const start = await client.startPasskeyLogin(challenge);
      const credential = await getPasskey(start.publicKey);
      await client.finishPasskeyLogin(start.challengeId, credential);
      onAuthenticated();
    } catch (cause) {
      console.error('passkey login failed', cause);
      setError(t(passkeyErrorKey(cause, 'login')));
    } finally {
      setPending(false);
    }
  }

  async function registerPasskeyForEnrollment() {
    if (passkeyName.trim() === '') {
      setError(t('auth.enter-a-name-for-the-passkey'));
      return;
    }
    if (password === '') {
      setError(t('account.enter-your-current-password'));
      return;
    }
    setPending(true);
    setError(null);
    try {
      const start = await client.startPasskeyRegistration(password);
      const credential = await createPasskey(start.publicKey);
      await client.finishPasskeyRegistration(
        start.challengeId,
        passkeyName.trim(),
        credential,
      );
      onAuthenticated();
    } catch (cause) {
      console.error('passkey registration failed', cause);
      setError(t(passkeyErrorKey(cause, 'register')));
    } finally {
      setPending(false);
    }
  }

  async function resendVerification() {
    setError(null);
    setNotice(null);
    if (email.trim() === '') {
      setError(t('auth.enter-your-email-address'));
      return;
    }
    setPending(true);
    try {
      await client.requestEmailVerification(email.trim());
      setNotice(t('auth.if-the-account-exists-and-is-not'));
    } catch {
      setError(t('auth.could-not-request-verification'));
    } finally {
      setPending(false);
    }
  }

  const canPasskey =
    challenge !== null && methods.includes('webauthn') && webauthnAvailable();
  const canTotp = challenge !== null && methods.includes('totp');
  const showTotpForm = canTotp && (useTotp || !canPasskey);

  const dark =
    typeof document !== 'undefined' &&
    document.documentElement.dataset.theme === 'dark';

  return (
    <main id="neo-main" className="neo-auth">
      <div className="neo-auth__theme">
        <IconButton
          label={dark ? t('auth.switch-to-light-mode') : t('auth.switch-to-dark-mode')}
          variant="tertiary"
          onClick={() => {
            const next =
              document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
            document.documentElement.dataset.theme = next;
            onTheme(next);
          }}
        >
          {dark ? <SunIcon /> : <MoonIcon />}
        </IconButton>
      </div>
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{mode === 'login' ? t('auth.sign-in') : t('auth.recover-account')}</h1>
      <p>{t('auth.sign-in-to-the-neoid-console-with')}</p>
      {error ? <Alert tone="error" title={t('common.error')}>{error}</Alert> : null}
      {notice ? <Alert tone="success" title={t('auth.done')}>{notice}</Alert> : null}
      <Stack gap={4}>
        {recoveryCodes ? (
          <RecoveryCodesPanel
            codes={recoveryCodes}
            confirmLabel={t('common.i-have-saved-the-codes')}
            onConfirm={() => {
              setRecoveryCodes(null);
              onAuthenticated();
            }}
          />
        ) : codesMissing ? (
          <>
            <Alert tone="warning" title={t('auth.second-factor-required')}>
              {t('common.enrollment-completed-but-the-recovery-codes-could')}
            </Alert>
            <p>
              {t('auth.they-will-not-be-shown-again-if')}
            </p>
            <Button onClick={onAuthenticated}>{t('auth.continue-without-codes')}</Button>
          </>
        ) : (
          <>
        {enrollmentRequired ? (
          enrollment ? (
            <>
              <Alert tone="info" title={t('auth.second-factor-required')}>
                {t('account.scan-the-qr-code-with-your-authenticator')}
              </Alert>
              {enrollment.qrDataUri ? (
                <img
                  src={enrollment.qrDataUri}
                  alt={t('auth.qr-code-to-set-up-the-second')}
                  width={192}
                  height={192}
                />
              ) : null}
              <p>
                {t('account.or-enter-this-secret')} <code>{enrollment.secret}</code>
              </p>
              <TextField
                label={t('account.verification-code')}
                hint={t('auth.6-digit-code')}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={enrollCode}
                onChange={(event) => setEnrollCode(event.currentTarget.value)}
              />
            </>
          ) : (
            <>
              <Alert tone="info" title={t('auth.second-factor-required')}>
                {t('auth.your-organization-requires-a-second-factor-set')}
              </Alert>
              <TextField
                label={t('account.current-password')}
                hint={t('mfa.enrollment-code-hint')}
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.currentTarget.value)}
              />
              {webauthnAvailable() ? (
                <>
                  <TextField
                    label={t('account.passkey-name')}
                    hint={t('account.for-example-phone-or-laptop')}
                    value={passkeyName}
                    onChange={(event) => setPasskeyName(event.currentTarget.value)}
                  />
                  <Button
                    variant="secondary"
                    loading={pending}
                    loadingLabel={t('account.preparing')}
                    onClick={registerPasskeyForEnrollment}
                  >
                    {t('auth.set-up-passkey')}
                  </Button>
                </>
              ) : (
                <Alert tone="info" title={t('account.passkeys-unavailable')}>
                  {t('account.your-browser-does-not-support-passkeys')}
                </Alert>
              )}
            </>
          )
        ) : challenge ? (
          <>
            {showTotpForm ? (
              <TextField
                label={t('account.verification-code')}
                hint={t('auth.6-digit-code-or-one-of-your')}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={mfaCode}
                onChange={(event) => setMfaCode(event.currentTarget.value)}
              />
            ) : null}
            {methods.includes('webauthn') && !webauthnAvailable() ? (
              <Alert tone="info" title={t('account.passkeys-unavailable')}>
                {t('account.your-browser-does-not-support-passkeys')}
              </Alert>
            ) : null}
          </>
        ) : (
          <>
            <TextField
              label={t('admin.email-2')}
              type="email"
              required
              value={email}
              onChange={(event) => setEmail(event.currentTarget.value)}
            />
            {mode === 'reset' ? (
              <TextField
                label={t('auth.recovery-token')}
                hint={t('auth.leave-it-empty-to-request-a-new')}
                value={token}
                onChange={(event) => setToken(event.currentTarget.value)}
              />
            ) : null}
            <TextField
              label={t('admin.password')}
              type="password"
              required={mode === 'login' || token.trim() !== ''}
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
          </>
        )}
        <Button
          loading={pending}
          loadingLabel={t('admin.sending')}
          onClick={
            enrollmentRequired && !enrollment
              ? startEnrollment
              : challenge
                ? showTotpForm
                  ? submit
                  : usePasskey
                : submit
          }
        >
          {enrollmentRequired
            ? enrollment
              ? t('auth.verify')
              : t('auth.set-up-second-factor')
            : challenge
              ? showTotpForm
                ? t('auth.verify')
                : t('account.use-passkey')
              : mode === 'login'
                ? t('auth.sign-in-2')
                : t('common.continue')}
        </Button>
        {challenge && canPasskey && canTotp ? (
          <Button
            variant="secondary"
            loading={pending}
            onClick={() => setUseTotp(!showTotpForm)}
          >
            {showTotpForm ? t('account.use-passkey') : t('auth.use-verification-code')}
          </Button>
        ) : null}
        {challenge ? (
          <Button
            variant="tertiary"
            onClick={() => {
              setChallenge(null);
              setMethods([]);
              setUseTotp(false);
              setMfaCode('');
              setNotice(null);
              setError(null);
            }}
          >
            {t('auth.back-to-sign-in')}
          </Button>
        ) : enrollmentRequired ? (
          <Button
            variant="tertiary"
            onClick={async () => {
              await client.logout();
              onAuthenticated();
            }}
          >
            {t('auth.sign-out')}
          </Button>
        ) : (
          <Button variant="tertiary" onClick={() => setMode(mode === 'login' ? 'reset' : 'login')}>
            {mode === 'login' ? t('auth.forgot-my-password') : t('auth.back-to-sign-in')}
          </Button>
        )}
        {mode === 'login' && !challenge && !enrollmentRequired ? (
          <Button variant="tertiary" onClick={resendVerification}>
            {t('auth.resend-email-verification')}
          </Button>
        ) : null}
          </>
        )}
      </Stack>
    </main>
  );
}
