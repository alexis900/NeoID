import { useEffect, useState } from 'react';
import { Alert, Button, Checkbox, Stack } from '@neoui/react';
import { useI18n } from './i18n.js';

/** Copies the codes as plain text. Returns false when the clipboard is unavailable. */
export async function copyRecoveryCodes(codes: string[]): Promise<boolean> {
  if (!navigator.clipboard?.writeText) return false;
  try {
    await navigator.clipboard.writeText(codes.join('\n'));
    return true;
  } catch {
    return false;
  }
}

/** Downloads the codes as a text file. Never stores them in browser storage. */
export function downloadRecoveryCodes(codes: string[]): boolean {
  if (typeof document === 'undefined' || typeof URL.createObjectURL !== 'function') {
    return false;
  }
  const blob = new Blob([`${codes.join('\n')}\n`], {
    type: 'text/plain;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'neoid-recovery-codes.txt';
  anchor.rel = 'noopener';
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
  return true;
}

/** One-time recovery codes panel shared by login enrollment and account settings. */
export function RecoveryCodesPanel({
  codes,
  onConfirm,
  confirmLabel,
}: {
  codes: string[];
  onConfirm: () => void;
  confirmLabel?: string;
}) {
  const { t } = useI18n();
  const [saved, setSaved] = useState(false);
  const [copyState, setCopyState] = useState<'idle' | 'ok' | 'error'>('idle');
  const [downloadState, setDownloadState] = useState<'idle' | 'ok' | 'error'>('idle');

  useEffect(() => {
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, []);

  if (codes.length === 0) {
    return (
      <Alert tone="error" title={t('common.error')}>
        {t('common.enrollment-completed-but-the-recovery-codes-could')}
      </Alert>
    );
  }

  return (
    <Stack gap={4}>
      <Alert tone="warning" title={t('app.save-them-now')}>
        {t('app.they-will-not-be-shown-again-each')}
      </Alert>
      <p>{t('app.they-will-not-be-shown-again-if')}</p>
      <ul aria-label={t('app.recovery-codes')}>
        {codes.map((code) => (
          <li key={code}>
            <code>{code}</code>
          </li>
        ))}
      </ul>
      <Stack gap={2} direction="row">
        <Button
          variant="secondary"
          onClick={async () => {
            setCopyState((await copyRecoveryCodes(codes)) ? 'ok' : 'error');
          }}
        >
          {t('app.copy-codes')}
        </Button>
        <Button
          variant="secondary"
          onClick={() => {
            setDownloadState(downloadRecoveryCodes(codes) ? 'ok' : 'error');
          }}
        >
          {t('app.download-codes')}
        </Button>
      </Stack>
      {copyState !== 'idle' ? (
        <p role="status">
          {copyState === 'ok'
            ? t('app.codes-copied')
            : t('app.automatic-copy-failed-select-the-codes-and')}
        </p>
      ) : null}
      {downloadState !== 'idle' ? (
        <p role="status">
          {downloadState === 'ok'
            ? t('app.codes-downloaded')
            : t('app.could-not-download-the-codes')}
        </p>
      ) : null}
      <Checkbox
        label={t('common.i-have-saved-the-codes')}
        checked={saved}
        onChange={(event) => setSaved(event.currentTarget.checked)}
      />
      <Button disabled={!saved} onClick={onConfirm}>
        {confirmLabel ?? t('common.continue')}
      </Button>
    </Stack>
  );
}
