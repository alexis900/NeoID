import { useEffect, useState } from 'react';
import {
  Button,
  Checkbox,
  PageHeader,
  ReleaseNotes,
  SelectField,
  Stack,
  TextField,
  useToast,
} from '@neoui/react';
import { LOCALES as UI_LOCALES, useI18n } from '../i18n.js';
import { MfaSettings } from './MfaSettings.js';
import { PasskeySettings } from './PasskeySettings.js';
import type { ApiClient, Changelog, MfaStatus } from '../api/types.js';

export function AccountSettings({
  client,
  initialTheme,
  initialTimezone,
  initialNotifySecurityEmail,
  onTheme,
  onLocale,
}: {
  client: ApiClient;
  initialTheme: 'light' | 'dark' | 'system';
  initialTimezone: string;
  initialNotifySecurityEmail: boolean;
  onTheme: (theme: 'light' | 'dark' | 'system') => void;
  onLocale: (locale: string) => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const [theme, setTheme] = useState<'light' | 'dark' | 'system'>(initialTheme);
  const [language, setLanguage] = useState(locale);
  const [timezone, setTimezone] = useState(initialTimezone);
  const [securityEmails, setSecurityEmails] = useState(initialNotifySecurityEmail);
  const [zones] = useState<string[]>(() => {
    const supported = (
      Intl as unknown as { supportedValuesOf?: (key: string) => string[] }
    ).supportedValuesOf?.('timeZone');
    const base =
      Array.isArray(supported) && supported.length > 0
        ? supported
        : ['UTC', 'Europe/Madrid', 'Europe/London', 'America/New_York', 'America/Los_Angeles'];
    return base.includes(initialTimezone) ? base : [initialTimezone, ...base];
  });
  const [pending, setPending] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changing, setChanging] = useState(false);
  const [mfa, setMfa] = useState<MfaStatus | null | undefined>(undefined);
  const [changelog, setChangelog] = useState<Changelog | null>(null);
  const [verificationCode, setVerificationCode] = useState('');

  useEffect(() => {
    setLanguage(locale);
  }, [locale]);

  useEffect(() => {
    let active = true;
    client
      .getChangelog()
      .then((value) => active && setChangelog(value))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  useEffect(() => {
    let active = true;
    client
      .mfaStatus()
      .then((status) => active && setMfa(status))
      .catch(() => {
        if (active) setMfa(null);
      });
    return () => {
      active = false;
    };
  }, [client, t]);

  async function save() {
    setPending(true);
    try {
      await client.setTheme(theme);
      await client.setLocale(language);
      await client.setTimezone(timezone);
      await client.setSecurityNotifications(securityEmails);
      onTheme(theme);
      onLocale(language);
      document.documentElement.dataset.theme =
        theme === 'system'
          ? window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark'
            : 'light'
          : theme;
      notify({ title: t('Preferencias guardadas'), tone: 'success' });
    } catch {
      notify({ title: t('No se pudo guardar'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  async function updatePassword() {
    setChanging(true);
    try {
      if (mfa?.enabled) await client.stepUp(verificationCode.trim());
      await client.changePassword(currentPassword, newPassword);
      notify({ title: t('Contraseña actualizada'), tone: 'success' });
      window.location.reload();
    } catch {
      notify({ title: t('No se pudo cambiar la contraseña'), tone: 'error' });
    } finally {
      setChanging(false);
    }
  }

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('Mi cuenta')}
        description={t('Tema, idioma, zona horaria y avisos de tu cuenta.')}
      />
      <Stack gap={4}>
        <SelectField
          label={t('Tema')}
          value={theme}
          onChange={(event) =>
            setTheme(event.currentTarget.value as 'light' | 'dark' | 'system')
          }
        >
          <option value="system">{t('Sistema')}</option>
          <option value="light">{t('Claro')}</option>
          <option value="dark">{t('Oscuro')}</option>
        </SelectField>
        <SelectField
          label={t('Idioma')}
          value={language}
          onChange={(event) => setLanguage(event.currentTarget.value)}
        >
          {UI_LOCALES.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t('Zona horaria')}
          value={timezone}
          onChange={(event) => setTimezone(event.currentTarget.value)}
        >
          {zones.map((zone) => (
            <option key={zone} value={zone}>
              {zone}
            </option>
          ))}
        </SelectField>
        <Checkbox
          label={t('Avisarme por email de cambios de seguridad')}
          checked={securityEmails}
          onChange={(event) => setSecurityEmails(event.currentTarget.checked)}
        />
        <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
          {t('Guardar')}
        </Button>
      </Stack>

      <Stack gap={4}>
        <h2>{t('Cambiar contraseña')}</h2>
        <TextField
          label={t('Contraseña actual')}
          type="password"
          value={currentPassword}
          onChange={(event) => setCurrentPassword(event.currentTarget.value)}
        />
        <TextField
          label={t('Nueva contraseña')}
          type="password"
          hint={t('Mínimo 12 caracteres; no puede contener el correo ni el nombre.')}
          value={newPassword}
          onChange={(event) => setNewPassword(event.currentTarget.value)}
        />
        {mfa?.enabled ? (
          <TextField
            label={t('Código de verificación')}
            hint={t('Necesario para elevar la sesión antes de cambiar la contraseña.')}
            inputMode="numeric"
            autoComplete="one-time-code"
            value={verificationCode}
            onChange={(event) => setVerificationCode(event.currentTarget.value)}
          />
        ) : null}
        <Button loading={changing} loadingLabel={t('Guardando')} onClick={updatePassword}>
          {t('Cambiar contraseña')}
        </Button>
      </Stack>

      <MfaSettings client={client} status={mfa} onStatusChange={setMfa} />
      <PasskeySettings client={client} />
      <ReleaseNotes
        title={`${t('Novedades de la versión')} ${changelog?.version ?? ''}`.trim()}
        markdown={changelog?.markdown ?? t('No hay notas de versión disponibles.')}
      />
    </Stack>
  );
}
