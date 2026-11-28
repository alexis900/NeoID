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
        notify({ title: t('Configuración de correo guardada'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo guardar el correo'), tone: 'error' });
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
        notify({ title: t('Correo de prueba enviado'), tone: 'success' });
      } catch {
        notify({ title: t('No se pudo enviar la prueba'), tone: 'error' });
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
        notify({ title: t('Configuración guardada'), tone: 'success' });
      } catch (cause) {
        notify({
          title: t('No se pudo guardar'),
          description: cause instanceof Error ? t(cause.message) : t('Revisa los valores'),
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
        title={t('Configuración')}
        description={t('Marca, correo y otras opciones del producto.')}
      />
      <Switch
        label={t('Mostrar todas las secciones')}
        hint={t('Desactivado solo se ven los apartados principales.')}
        checked={allOpen}
        onCheckedChange={(next) => setSections({ branding: next, email: next })}
      />
      <Disclosure
        title={t('Marca e identidad')}
        description={t('Nombre y logo del producto.')}
        open={sections.branding}
        onOpenChange={(next) => setSections((value) => ({ ...value, branding: next }))}
      >
        <Card>
          <Brand markSrc={logoUrl || undefined} productName={productName || 'NeoID'} />
        </Card>
        <Stack gap={4}>
          <TextField
            label={t('Nombre del producto')}
            value={productName}
            maxLength={40}
            onChange={(event) => setProductName(event.currentTarget.value)}
            hint={t('Se muestra en el login y en la cabecera.')}
          />
          <TextField
            label={t('URL del logo')}
            value={logoUrl}
            hint={t('https://… o una ruta del propio sitio. Déjalo vacío para usar la marca integrada.')}
            onChange={(event) => setLogoUrl(event.currentTarget.value)}
          />
          <Button loading={pending} loadingLabel={t('Guardando')} onClick={save}>
            {t('Guardar')}
          </Button>
        </Stack>
      </Disclosure>

      <Disclosure
        title={t('Correo')}
        description={t('Envío de verificaciones, invitaciones y restablecimientos.')}
        open={sections.email}
        onOpenChange={(next) => setSections((value) => ({ ...value, email: next }))}
      >
        {email ? (
          <>
            <SelectField
              label={t('Modo')}
              value={email.mode}
              onChange={(event) =>
                setEmail({
                  ...email,
                  mode: event.currentTarget.value as EmailSettings['mode'],
                })
              }
            >
              <option value="discard">{t('Descartar (sin envío)')}</option>
              <option value="file">{t('Archivo local')}</option>
              <option value="smtp">SMTP</option>
            </SelectField>
            <TextField
              label={t('Servidor SMTP')}
              value={email.host}
              onChange={(event) => setEmail({ ...email, host: event.currentTarget.value })}
            />
            <TextField
              label={t('Puerto')}
              type="number"
              value={String(email.port)}
              onChange={(event) =>
                setEmail({ ...email, port: Number(event.currentTarget.value) })
              }
            />
            <TextField
              label={t('Usuario SMTP')}
              value={email.username}
              onChange={(event) => setEmail({ ...email, username: event.currentTarget.value })}
            />
            <TextField
              label={t('Contraseña SMTP')}
              type="password"
              value={emailPassword}
              hint={
                email.passwordConfigured
                  ? t('Ya hay una contraseña guardada; déjalo vacío para conservarla.')
                  : t('Sin contraseña guardada.')
              }
              onChange={(event) => setEmailPassword(event.currentTarget.value)}
            />
            <TextField
              label={t('Remitente')}
              type="email"
              value={email.from}
              onChange={(event) => setEmail({ ...email, from: event.currentTarget.value })}
            />
            <Checkbox
              label={t('Exigir TLS')}
              checked={email.tls}
              onChange={(event) => setEmail({ ...email, tls: event.currentTarget.checked })}
            />
            <Stack gap={2} direction="row">
              <Button loading={emailPending} loadingLabel={t('Guardando')} onClick={saveEmail}>
                {t('Guardar correo')}
              </Button>
              <Button
                variant="secondary"
                loading={testing}
                loadingLabel={t('Enviando')}
                onClick={testEmail}
              >
                {t('Enviar prueba')}
              </Button>
            </Stack>
          </>
        ) : (
          <LoadingState label={t('Cargando correo')} />
        )}
      </Disclosure>
    </Stack>
  );
}
