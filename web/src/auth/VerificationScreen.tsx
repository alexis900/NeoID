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
      <h1>{t('Verificar correo')}</h1>
      {status === 'pending' ? <LoadingState label={t('Verificando correo')} /> : null}
      {status === 'done' ? (
        <Alert tone="success" title={t('Hecho')}>
          {t('Correo verificado. Ya puedes iniciar sesión.')}
        </Alert>
      ) : null}
      {status === 'error' ? (
        <Alert tone="error" title={t('Error')}>
          {t('El enlace no es válido o ha caducado.')}
        </Alert>
      ) : null}
      {status === 'pending' ? null : (
        <Button onClick={onContinue}>{t('Continuar')}</Button>
      )}
    </main>
  );
}
