import { Alert, Button, LoadingState } from '@neoui/react';
import { Brand } from '../Brand.js';
import { useI18n } from '../i18n.js';
import type { Branding } from '../api/types.js';

export function VerificationScreen({
  status,
  branding,
  onContinue,
}: {
  status: 'pending' | 'done' | 'error';
  branding: Branding;
  onContinue: () => void;
}) {
  const { t } = useI18n();
  return (
    <main id="neo-main" className="neo-auth">
      <Brand
        markSrc={branding.logoUrl ?? undefined}
        productName={branding.productName}
      />
      <h1>{t('auth.verify-email')}</h1>
      {status === 'pending' ? <LoadingState label={t('auth.verifying-email')} /> : null}
      {status === 'done' ? (
        <Alert tone="success" title={t('auth.done')}>
          {t('auth.email-verified-you-can-sign-in-now')}
        </Alert>
      ) : null}
      {status === 'error' ? (
        <Alert tone="error" title={t('common.error')}>
          {t('auth.the-link-is-invalid-or-has-expired')}
        </Alert>
      ) : null}
      {status === 'pending' ? null : (
        <Button onClick={onContinue}>{t('common.continue')}</Button>
      )}
    </main>
  );
}
