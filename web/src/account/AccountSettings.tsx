import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import {
  Avatar,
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
import { useStepUp } from './useStepUp.js';
import type { ApiClient, Changelog, MfaStatus } from '../api/types.js';

const AVATAR_TYPES = ['image/png', 'image/jpeg', 'image/webp'];
const AVATAR_MAX_BYTES = 2 * 1024 * 1024;

export function AccountSettings({
  client,
  initialTheme,
  initialTimezone,
  initialNotifySecurityEmail,
  mfaEnabled,
  passkeyEnabled,
  stepUpFresh,
  onTheme,
  onLocale,
}: {
  client: ApiClient;
  initialTheme: 'light' | 'dark' | 'system';
  initialTimezone: string;
  initialNotifySecurityEmail: boolean;
  mfaEnabled: boolean;
  passkeyEnabled: boolean;
  stepUpFresh: boolean;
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
  const [avatarUrl, setAvatarUrl] = useState<string | null>(null);
  const [avatarBusy, setAvatarBusy] = useState(false);
  const avatarInput = useRef<HTMLInputElement>(null);
  const { run: runStepUp, dialog: stepUpDialog } = useStepUp(
    client,
    mfaEnabled,
    passkeyEnabled,
    stepUpFresh,
  );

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

  useEffect(() => {
    let active = true;
    client
      .currentSession()
      .then((session) => {
        if (active) setAvatarUrl(session?.avatarUrl ?? null);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  async function onAvatarSelected(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0] ?? null;
    event.currentTarget.value = '';
    if (!file) return;
    if (!AVATAR_TYPES.includes(file.type)) {
      notify({ title: t('account.avatar.invalid-format'), tone: 'error' });
      return;
    }
    if (file.size > AVATAR_MAX_BYTES) {
      notify({ title: t('account.avatar.too-large'), tone: 'error' });
      return;
    }
    setAvatarBusy(true);
    try {
      const uploaded = await client.uploadAvatar(file);
      setAvatarUrl(uploaded.url);
      notify({ title: t('account.avatar.updated'), tone: 'success' });
    } catch {
      notify({ title: t('account.avatar.upload-failed'), tone: 'error' });
    } finally {
      setAvatarBusy(false);
    }
  }

  async function removeAvatar() {
    setAvatarBusy(true);
    try {
      await client.deleteAvatar();
      setAvatarUrl(null);
      notify({ title: t('account.avatar.removed'), tone: 'success' });
    } catch {
      notify({ title: t('account.avatar.remove-failed'), tone: 'error' });
    } finally {
      setAvatarBusy(false);
    }
  }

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
      notify({ title: t('account.preferences-saved'), tone: 'success' });
    } catch {
      notify({ title: t('common.save-failed'), tone: 'error' });
    } finally {
      setPending(false);
    }
  }

  async function changePasswordNow() {
    setChanging(true);
    try {
      await client.changePassword(currentPassword, newPassword);
      notify({ title: t('account.password-updated'), tone: 'success' });
      window.location.reload();
    } catch {
      notify({ title: t('account.could-not-change-the-password'), tone: 'error' });
    } finally {
      setChanging(false);
    }
  }

  function updatePassword() {
    void runStepUp(changePasswordNow);
  }

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('account.title')}
        description={t('account.theme-language-time-zone-and-account-notices')}
      />
      <Stack gap={3}>
        <h2>{t('account.avatar.title')}</h2>
        <Stack gap={4} direction="row">
          <Avatar name={t('account.title')} src={avatarUrl ?? undefined} size="lg" />
          <Stack gap={2}>
            <input
              ref={avatarInput}
              type="file"
              accept={AVATAR_TYPES.join(',')}
              hidden
              onChange={onAvatarSelected}
            />
            <Stack gap={2} direction="row">
              <Button
                loading={avatarBusy}
                loadingLabel={t('account.avatar.uploading')}
                onClick={() => avatarInput.current?.click()}
              >
                {avatarUrl ? t('account.avatar.change') : t('account.avatar.upload')}
              </Button>
              {avatarUrl ? (
                <Button variant="tertiary" disabled={avatarBusy} onClick={removeAvatar}>
                  {t('account.avatar.remove')}
                </Button>
              ) : null}
            </Stack>
            <span>{t('account.avatar.hint')}</span>
          </Stack>
        </Stack>
      </Stack>
      <Stack gap={4}>
        <SelectField
          label={t('account.theme')}
          value={theme}
          onChange={(event) =>
            setTheme(event.currentTarget.value as 'light' | 'dark' | 'system')
          }
        >
          <option value="system">{t('common.system')}</option>
          <option value="light">{t('account.light')}</option>
          <option value="dark">{t('account.dark')}</option>
        </SelectField>
        <SelectField
          label={t('account.language')}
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
          label={t('account.time-zone')}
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
          label={t('account.email-me-about-security-changes')}
          checked={securityEmails}
          onChange={(event) => setSecurityEmails(event.currentTarget.checked)}
        />
        <Button loading={pending} loadingLabel={t('common.saving')} onClick={save}>
          {t('common.save')}
        </Button>
      </Stack>

      <Stack gap={4}>
        <h2>{t('account.change-password')}</h2>
        <TextField
          label={t('account.current-password')}
          type="password"
          value={currentPassword}
          onChange={(event) => setCurrentPassword(event.currentTarget.value)}
        />
        <TextField
          label={t('account.new-password')}
          type="password"
          hint={t('account.at-least-12-characters-it-cannot-contain')}
          value={newPassword}
          onChange={(event) => setNewPassword(event.currentTarget.value)}
        />
        <Button loading={changing} loadingLabel={t('common.saving')} onClick={updatePassword}>
          {t('account.change-password')}
        </Button>
      </Stack>

      <MfaSettings client={client} status={mfa} onStatusChange={setMfa} />
      <PasskeySettings client={client} />
      {stepUpDialog}
      <ReleaseNotes
        title={`${t('account.release-notes')} ${changelog?.version ?? ''}`.trim()}
        markdown={changelog?.markdown ?? t('account.no-release-notes-are-available')}
      />
    </Stack>
  );
}
