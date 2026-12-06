import { useEffect, useState } from 'react';
import { Alert, Button, LoadingState, Stack } from '@neoui/react';
import { useI18n } from '../i18n.js';
import type { ApiClient, Organization } from '../api/types.js';

/** Lets the user pick the organization for an authorization request. */
export function OrganizationChoiceScreen({
  client,
  continueUrl,
}: {
  client: ApiClient;
  continueUrl: string;
}) {
  const { t } = useI18n();
  const [organizations, setOrganizations] = useState<Organization[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    client
      .listOrganizations()
      .then((result) => active && setOrganizations(result))
      .catch(
        () => active && setError(t('auth.could-not-load-organizations')),
      );
    return () => {
      active = false;
    };
  }, [client, t]);

  function choose(organization: Organization) {
    const target = new URL(continueUrl, window.location.origin);
    target.searchParams.set('neoid_organization', organization.slug);
    window.location.assign(target.toString());
  }

  if (error) {
    return (
      <main id="neo-main" className="neo-auth">
        <Alert tone="error" title={t('common.error')}>
          {error}
        </Alert>
      </main>
    );
  }

  if (!organizations) return <LoadingState label={t('auth.loading-organizations')} />;

  return (
    <main id="neo-main" className="neo-auth">
      <Stack gap={4}>
        <h1>{t('auth.choose-an-organization')}</h1>
        <p>{t('auth.the-application-will-use-the-selected-organization')}</p>
        <Stack gap={3}>
          {organizations.map((organization) => (
            <Button
              key={organization.id}
              variant="secondary"
              onClick={() => choose(organization)}
            >
              {organization.name}
            </Button>
          ))}
        </Stack>
      </Stack>
    </main>
  );
}
