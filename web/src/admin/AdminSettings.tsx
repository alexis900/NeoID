import { useEffect, useState } from 'react';
import {
  Button,
  Card,
  Checkbox,
  Disclosure,
  LoadingState,
  PageHeader,
  SelectField,
  Stack,
  Switch,
  TextField,
  useToast,
} from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import type { ApiClient, Branding, EmailSettings } from '../api/types.js';

export function AdminSettings({
  client,
  branding,
  onSaved,
  runStepUp,
}: {
  client: ApiClient;
  branding: Branding;
  onSaved: (branding: Branding) => void;
  runStepUp: (action: () => Promise<void>) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [productName, setProductName] = useState(branding.productName);
  const [logoUrl, setLogoUrl] = useState(branding.logoUrl ?? '');
  const [pending, setPending] = useState(false);
  const [email, setEmail] = useState<EmailSettings | null>(null);
  const [emailPassword, setEmailPassword] = useState('');
  const [emailPending, setEmailPending] = useState(false);
  const [testing, setTesting] = useState(false);
  const [sections, setSections] = useState({ branding: false, email: false });
  const allOpen = sections.branding && sections.email;

  useEffect(() => {
    let active = true;
    client
      .getEmailSettings()
      .then((result) => active && setEmail(result))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  function saveEmail() {
    const current = email;
    if (!current) return;
    void runStepUp(async () => {
      setEmailPending(true);
      try {
        await client.updateEmailSettings(current, emailPassword);
        setEmailPassword('');
        const refreshed = await client.getEmailSettings();
        setEmail(refreshed);
        notify({ title: t('admin.email-settings-saved'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-save-email-settings'), tone: 'error' });
      } finally {
        setEmailPending(false);
      }
    });
  }

  function testEmail() {
    void runStepUp(async () => {
      setTesting(true);
      try {
        await client.testEmail();
        notify({ title: t('admin.test-email-sent'), tone: 'success' });
      } catch {
        notify({ title: t('admin.could-not-send-the-test'), tone: 'error' });
      } finally {
        setTesting(false);
      }
    });
  }

  function save() {
    void runStepUp(async () => {
      setPending(true);
      try {
        const saved = await client.updateBranding({
          productName: productName.trim(),
          logoUrl: logoUrl.trim() === '' ? null : logoUrl.trim(),
        });
        onSaved(saved);
        notify({ title: t('admin.settings-saved'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('common.save-failed'),
          description: cause instanceof Error ? t(cause.message) : t('admin.check-the-values'),
          tone: 'error',
        });
      } finally {
        setPending(false);
      }
    });
  }

  return (
    <Stack gap={6}>
      <PageHeader
        title={t('admin.settings')}
        description={t('admin.branding-email-and-other-product-options')}
      />
      <Switch
        label={t('admin.show-all-sections')}
        hint={t('admin.when-off-only-the-main-sections-are')}
        checked={allOpen}
        onCheckedChange={(next) => setSections({ branding: next, email: next })}
      />
      <Disclosure
        title={t('admin.brand-and-identity')}
        description={t('admin.product-name-and-logo')}
        open={sections.branding}
        onOpenChange={(next) => setSections((value) => ({ ...value, branding: next }))}
      >
        <Card>
          <Brand markSrc={logoUrl || undefined} productName={productName || 'NeoID'} />
        </Card>
        <Stack gap={4}>
          <TextField
            label={t('admin.product-name')}
            value={productName}
            maxLength={40}
            onChange={(event) => setProductName(event.currentTarget.value)}
            hint={t('admin.shown-on-the-login-screen-and-header')}
          />
          <TextField
            label={t('admin.logo-url')}
            value={logoUrl}
            hint={t('admin.https-or-a-path-on-this-site')}
            onChange={(event) => setLogoUrl(event.currentTarget.value)}
          />
          <Button loading={pending} loadingLabel={t('common.saving')} onClick={save}>
            {t('common.save')}
          </Button>
        </Stack>
      </Disclosure>

      <Disclosure
        title={t('admin.email')}
        description={t('admin.delivery-of-verifications-invitations-and-resets')}
        open={sections.email}
        onOpenChange={(next) => setSections((value) => ({ ...value, email: next }))}
      >
        {email ? (
          <>
            <SelectField
              label={t('admin.mode')}
              value={email.mode}
              onChange={(event) =>
                setEmail({
                  ...email,
                  mode: event.currentTarget.value as EmailSettings['mode'],
                })
              }
            >
              <option value="discard">{t('admin.discard-no-delivery')}</option>
              <option value="file">{t('admin.local-file')}</option>
              <option value="smtp">SMTP</option>
            </SelectField>
            <TextField
              label={t('admin.smtp-server')}
              value={email.host}
              onChange={(event) => setEmail({ ...email, host: event.currentTarget.value })}
            />
            <TextField
              label={t('admin.port')}
              type="number"
              value={String(email.port)}
              onChange={(event) =>
                setEmail({ ...email, port: Number(event.currentTarget.value) })
              }
            />
            <TextField
              label={t('admin.smtp-username')}
              value={email.username}
              onChange={(event) => setEmail({ ...email, username: event.currentTarget.value })}
            />
            <TextField
              label={t('admin.smtp-password')}
              type="password"
              value={emailPassword}
              hint={
                email.passwordConfigured
                  ? t('admin.a-password-is-already-stored-leave-empty')
                  : t('admin.no-password-stored')
              }
              onChange={(event) => setEmailPassword(event.currentTarget.value)}
            />
            <TextField
              label={t('admin.sender')}
              type="email"
              value={email.from}
              onChange={(event) => setEmail({ ...email, from: event.currentTarget.value })}
            />
            <TextField
              label={t('admin.sender-name')}
              value={email.fromName}
              hint={t('admin.sender-name-hint')}
              onChange={(event) => setEmail({ ...email, fromName: event.currentTarget.value })}
            />
            <Checkbox
              label={t('admin.require-tls')}
              checked={email.tls}
              onChange={(event) => setEmail({ ...email, tls: event.currentTarget.checked })}
            />
            <Stack gap={2} direction="row">
              <Button loading={emailPending} loadingLabel={t('common.saving')} onClick={saveEmail}>
                {t('admin.save-email')}
              </Button>
              <Button
                variant="secondary"
                loading={testing}
                loadingLabel={t('admin.sending')}
                onClick={testEmail}
              >
                {t('admin.send-test')}
              </Button>
            </Stack>
          </>
        ) : (
          <LoadingState label={t('admin.loading-email-settings')} />
        )}
      </Disclosure>
    </Stack>
  );
}
