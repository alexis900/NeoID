import { createContext, useContext, useEffect, type ReactNode } from 'react';
import { en } from './locales/en.js';
import { es } from './locales/es.js';


type Context = { locale: string; t: (source: string) => string };

const I18nContext = createContext<Context>({ locale: 'es', t: (source) => source });

export function I18nProvider({
  locale,
  children,
}: {
  locale: string;
  children: ReactNode;
}) {
  const catalog = locale.startsWith('en') ? en : es;
  const t = (source: string) => catalog[source] ?? source;
  useEffect(() => {
    document.documentElement.lang = locale.startsWith('en') ? 'en' : 'es';
  }, [locale]);
  return <I18nContext.Provider value={{ locale, t }}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return useContext(I18nContext);
}

export const LOCALES = [
  { value: 'es', label: 'Español' },
  { value: 'en', label: 'English' },
];
