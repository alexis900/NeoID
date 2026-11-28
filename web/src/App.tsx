import { useEffect, useState } from 'react';
import { ToastProvider } from '@neoui/react';
import { I18nProvider } from './i18n.js';
import { Gate } from './auth/Gate.js';
import type { ApiClient, Branding } from './api/types.js';

export function App({ client }: { client: ApiClient }) {
  const [locale, setLocale] = useState('es');
  const [branding, setBranding] = useState<Branding>({
    productName: 'NeoID',
    logoUrl: null,
  });
  const [theme, setTheme] = useState<'light' | 'dark' | 'system'>('system');

  useEffect(() => {
    const resolved =
      theme === 'system'
        ? window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light'
        : theme;
    document.documentElement.dataset.theme = resolved;
  }, [theme]);

  useEffect(() => {
    let active = true;
    client
      .getBranding()
      .then((result) => {
        if (!active) return;
        setBranding(result);
        document.title = result.productName;
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  return (
    <I18nProvider locale={locale}>
      <ToastProvider regionLabel="Notificaciones" closeLabel="Cerrar notificación">
        <Gate
          client={client}
          branding={branding}
          onBranding={setBranding}
          onTheme={setTheme}
          onLocale={setLocale}
          theme={theme}
        />
      </ToastProvider>
    </I18nProvider>
  );
}
