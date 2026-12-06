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
              t('Tu organización exige un segundo factor. Configúralo para continuar.'),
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
                ? t('Usa tu passkey para completar la verificación.')
                : t('Introduce el código de tu aplicación autenticadora.'),
            );
          } else {
            onAuthenticated();
          }
        }
      } else if (token.trim() === '') {
        await client.requestPasswordReset(email.trim());
        setNotice(t('Si la cuenta existe, recibirás un enlace de recuperación.'));
      } else {
        await client.confirmPasswordReset(token.trim(), password);
        setNotice(t('Contraseña actualizada. Ya puedes iniciar sesión.'));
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
          setError(t('Código no válido. Revisa el código de tu aplicación autenticadora.'));
        }
      } else {
        setError(
          challenge
            ? t('El código no es válido o ha caducado.')
            : t('No se pudo completar la operación. Revisa los datos e inténtalo de nuevo.'),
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
      setError(t('No se pudo iniciar la inscripción. Inténtalo de nuevo.'));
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
      setError(t('Escribe un nombre para la passkey.'));
      return;
    }
    if (password === '') {
      setError(t('Escribe tu contraseña actual.'));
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
      setError(t('Escribe tu correo electrónico.'));
      return;
    }
    setPending(true);
    try {
      await client.requestEmailVerification(email.trim());
      setNotice(t('Si la cuenta existe y no está verificada, recibirás un correo.'));
    } catch {
      setError(t('No se pudo solicitar la verificación.'));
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
          label={dark ? t('Cambiar a modo claro') : t('Cambiar a modo oscuro')}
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
      <h1>{mode === 'login' ? t('Iniciar sesión') : t('Recuperar cuenta')}</h1>
      <p>{t('Accede a la consola de NeoID con tu cuenta.')}</p>
      {error ? <Alert tone="error" title={t('Error')}>{error}</Alert> : null}
      {notice ? <Alert tone="success" title={t('Hecho')}>{notice}</Alert> : null}
      <Stack gap={4}>
        {recoveryCodes ? (
          <RecoveryCodesPanel
            codes={recoveryCodes}
            confirmLabel={t('He guardado los códigos')}
            onConfirm={() => {
              setRecoveryCodes(null);
              onAuthenticated();
            }}
          />
        ) : codesMissing ? (
          <>
            <Alert tone="warning" title={t('Segundo factor obligatorio')}>
              {t('La activación se completó, pero no se pudieron mostrar los códigos de recuperación.')}
            </Alert>
            <p>
              {t('No se volverán a mostrar. Si pierdes el dispositivo, un administrador debe restablecer tu segundo factor.')}
            </p>
            <Button onClick={onAuthenticated}>{t('Continuar sin códigos')}</Button>
          </>
        ) : (
          <>
        {enrollmentRequired ? (
          enrollment ? (
            <>
              <Alert tone="info" title={t('Segundo factor obligatorio')}>
                {t('Escanea el código QR con tu aplicación autenticadora.')}
              </Alert>
              {enrollment.qrDataUri ? (
                <img
                  src={enrollment.qrDataUri}
                  alt={t('Código QR para configurar el segundo factor')}
                  width={192}
                  height={192}
                />
              ) : null}
              <p>
                {t('O introduce este secreto:')} <code>{enrollment.secret}</code>
              </p>
              <TextField
                label={t('Código de verificación')}
                hint={t('Código de 6 dígitos.')}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={enrollCode}
                onChange={(event) => setEnrollCode(event.currentTarget.value)}
              />
            </>
          ) : (
            <>
              <Alert tone="info" title={t('Segundo factor obligatorio')}>
                {t('Tu organización exige un segundo factor. Configúralo para continuar.')}
              </Alert>
              <TextField
                label={t('Contraseña actual')}
                hint={t('La necesitas para confirmar la inscripción.')}
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.currentTarget.value)}
              />
              {webauthnAvailable() ? (
                <>
                  <TextField
                    label={t('Nombre de la passkey')}
                    hint={t('Por ejemplo, «Móvil» o «Portátil».')}
                    value={passkeyName}
                    onChange={(event) => setPasskeyName(event.currentTarget.value)}
                  />
                  <Button
                    variant="secondary"
                    loading={pending}
                    loadingLabel={t('Preparando')}
                    onClick={registerPasskeyForEnrollment}
                  >
                    {t('Configurar passkey')}
                  </Button>
                </>
              ) : (
                <Alert tone="info" title={t('Passkeys no disponibles')}>
                  {t('Tu navegador no admite passkeys.')}
                </Alert>
              )}
            </>
          )
        ) : challenge ? (
          <>
            {showTotpForm ? (
              <TextField
                label={t('Código de verificación')}
                hint={t('Código de 6 dígitos o uno de tus códigos de recuperación.')}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={mfaCode}
                onChange={(event) => setMfaCode(event.currentTarget.value)}
              />
            ) : null}
            {methods.includes('webauthn') && !webauthnAvailable() ? (
              <Alert tone="info" title={t('Passkeys no disponibles')}>
                {t('Tu navegador no admite passkeys.')}
              </Alert>
            ) : null}
          </>
        ) : (
          <>
            <TextField
              label={t('Correo electrónico')}
              type="email"
              required
              value={email}
              onChange={(event) => setEmail(event.currentTarget.value)}
            />
            {mode === 'reset' ? (
              <TextField
                label={t('Token de recuperación')}
                hint={t('Déjalo vacío para solicitar uno nuevo.')}
                value={token}
                onChange={(event) => setToken(event.currentTarget.value)}
              />
            ) : null}
            <TextField
              label={t('Contraseña')}
              type="password"
              required={mode === 'login' || token.trim() !== ''}
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
          </>
        )}
        <Button
          loading={pending}
          loadingLabel={t('Enviando')}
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
              ? t('Verificar')
              : t('Configurar segundo factor')
            : challenge
              ? showTotpForm
                ? t('Verificar')
                : t('Usar passkey')
              : mode === 'login'
                ? t('Entrar')
                : t('Continuar')}
        </Button>
        {challenge && canPasskey && canTotp ? (
          <Button
            variant="secondary"
            loading={pending}
            onClick={() => setUseTotp(!showTotpForm)}
          >
            {showTotpForm ? t('Usar passkey') : t('Usar código de verificación')}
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
            {t('Volver al inicio de sesión')}
          </Button>
        ) : enrollmentRequired ? (
          <Button
            variant="tertiary"
            onClick={async () => {
              await client.logout();
              onAuthenticated();
            }}
          >
            {t('Cerrar sesión')}
          </Button>
        ) : (
          <Button variant="tertiary" onClick={() => setMode(mode === 'login' ? 'reset' : 'login')}>
            {mode === 'login' ? t('He olvidado mi contraseña') : t('Volver al inicio de sesión')}
          </Button>
        )}
        {mode === 'login' && !challenge && !enrollmentRequired ? (
          <Button variant="tertiary" onClick={resendVerification}>
            {t('Reenviar verificación de correo')}
          </Button>
        ) : null}
          </>
        )}
      </Stack>
    </main>
  );
}
