import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import React from 'react';
import { renderToStaticMarkup as renderRaw } from 'react-dom/server';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const require = createRequire(import.meta.url);
const axe = require('axe-core');

let server;
let App;
let LoginScreen;
let MembersSection;
let MfaSettings;
let PasskeySettings;
let MfaVerificationScreen;
let shouldContinueAfterAuth;
let safeContinue;
let GroupsSection;
let RolesSection;
let roleAssignmentDiff;
let ApplicationsSection;
let ConsentScreen;
let OrganizationChoiceScreen;
let ToastProvider;
let mockClient;
let I18nProvider;

function renderToStaticMarkup(element) {
  return renderRaw(React.createElement(I18nProvider, { locale: 'es' }, element));
}

before(async () => {
  server = await createServer({
    configFile: new URL('../vite.config.ts', import.meta.url).pathname,
    root: new URL('..', import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: 'custom',
  });
  ({ App } = await server.ssrLoadModule('./src/App.tsx'));
  ({ LoginScreen } = await server.ssrLoadModule('./src/auth/LoginScreen.tsx'));
  ({ MembersSection } = await server.ssrLoadModule('./src/organizations/Members.tsx'));
  ({ MfaSettings } = await server.ssrLoadModule('./src/account/MfaSettings.tsx'));
  ({ PasskeySettings } = await server.ssrLoadModule('./src/account/PasskeySettings.tsx'));
  ({ MfaVerificationScreen } = await server.ssrLoadModule('./src/auth/MfaVerificationScreen.tsx'));
  ({ shouldContinueAfterAuth, safeContinue } = await server.ssrLoadModule('./src/auth/Gate.tsx'));
  ({ GroupsSection } = await server.ssrLoadModule('./src/organizations/Groups.tsx'));
  ({ RolesSection, roleAssignmentDiff } = await server.ssrLoadModule('./src/organizations/Roles.tsx'));
  ({ ApplicationsSection } = await server.ssrLoadModule('./src/organizations/Applications.tsx'));
  ({ ConsentScreen } = await server.ssrLoadModule('./src/auth/ConsentScreen.tsx'));
  ({ OrganizationChoiceScreen } = await server.ssrLoadModule('./src/auth/OrganizationChoiceScreen.tsx'));
  ({ ToastProvider } = await server.ssrLoadModule('@neoui/react'));
  ({ mockClient } = await server.ssrLoadModule('./src/api/mock.ts'));
  ({ I18nProvider } = await server.ssrLoadModule('./src/i18n.tsx'));
});

after(async () => {
  await server?.close();
});

describe('members states', () => {
  it('renders loading, error and empty states', () => {
    const loading = renderToStaticMarkup(
      React.createElement(MembersSection, { members: null, error: null, loading: true }),
    );
    assert.match(loading, /Cargando miembros/);

    const error = renderToStaticMarkup(
      React.createElement(MembersSection, {
        members: null,
        error: 'fallo',
        loading: false,
      }),
    );
    assert.match(error, /No se pudieron cargar los miembros/);

    const empty = renderToStaticMarkup(
      React.createElement(MembersSection, { members: [], error: null, loading: false }),
    );
    assert.match(empty, /Sin miembros/);
  });

  it('renders members with statuses', () => {
    const html = renderToStaticMarkup(
      React.createElement(MembersSection, {
        members: [
          { membershipId: '1', identityId: 'i1', displayName: 'Ada', email: 'ada@acme.test', status: 'active' },
          { membershipId: '2', identityId: 'i2', displayName: 'Alan', email: 'alan@acme.test', status: 'invited' },
        ],
        error: null,
        loading: false,
      }),
    );
    assert.match(html, /ada@acme.test/);
    assert.match(html, /Activo/);
    assert.match(html, /Invitado/);
  });
});

describe('login', () => {
  it('renders a generic login form without provider details', () => {
    const html = renderToStaticMarkup(
      React.createElement(LoginScreen, {
        client: mockClient,
        branding: { productName: 'NeoID', logoUrl: null },
        onAuthenticated() {},
      }),
    );
    assert.match(html, /Iniciar sesión/);
    assert.match(html, /Correo electrónico/);
    assert.match(html, /Contraseña/);
    assert.match(html, /He olvidado mi contraseña/);
  });

  it('renders the organization-required MFA enrollment state', () => {
    const html = renderToStaticMarkup(
      React.createElement(LoginScreen, {
        client: mockClient,
        branding: { productName: 'NeoID', logoUrl: null },
        enrollmentRequired: true,
        onAuthenticated() {},
      }),
    );
    assert.match(html, /Segundo factor obligatorio/);
    assert.match(html, /Configurar segundo factor/);
    assert.match(html, /Cerrar sesión/);
  });
});

describe('mfa settings', () => {
  it('renders the disabled and enabled states', () => {
    const disabled = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(MfaSettings, {
          client: mockClient,
          status: { enabled: false, factorId: null, confirmedAt: null, recoveryRemaining: 0 },
          onStatusChange() {},
        }),
      ),
    );
    assert.match(disabled, /Activar verificación en dos pasos/);

    const enabled = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(MfaSettings, {
          client: mockClient,
          status: {
            enabled: true,
            factorId: 'factor',
            confirmedAt: '2026-11-28 10:00',
            recoveryRemaining: 8,
          },
          onStatusChange() {},
        }),
      ),
    );
    assert.match(enabled, /Códigos de recuperación disponibles/);
    assert.match(enabled, /Regenerar códigos de recuperación/);
    assert.match(enabled, /Desactivar verificación en dos pasos/);
  });
});

describe('passkey settings', () => {
  it('renders the passkey section and its loading state', () => {
    const html = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(PasskeySettings, { client: mockClient }),
      ),
    );
    assert.match(html, /Passkeys/);
    assert.match(html, /Cargando passkeys/);
    assert.match(html, /Añade una passkey/);
  });
});

describe('OIDC continue redirect', () => {
  it('waits until enrollment and verification are complete', () => {
    const base = { mfaEnrollmentRequired: false, mfaVerificationRequired: false };
    assert.equal(shouldContinueAfterAuth(base), true);
    assert.equal(shouldContinueAfterAuth({ ...base, mfaEnrollmentRequired: true }), false);
    assert.equal(shouldContinueAfterAuth({ ...base, mfaVerificationRequired: true }), false);
    assert.equal(shouldContinueAfterAuth(null), false);
  });
});

describe('tenant MFA verification', () => {
  it('prompts for a second factor before entering the tenant', () => {
    const html = renderToStaticMarkup(
      React.createElement(MfaVerificationScreen, {
        client: mockClient,
        branding: { productName: 'NeoID', logoUrl: null },
        mfaEnabled: true,
        passkeyEnabled: false,
        onVerified() {},
        onLogout() {},
      }),
    );
    assert.match(html, /Verifica tu identidad/);
    assert.match(html, /La organización activa exige un segundo factor/);
    assert.match(html, /Código de verificación/);
    assert.match(html, /Cerrar sesión/);
  });
});

describe('authorization screens', () => {
  it('renders the groups and roles sections', () => {
    const groups = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(GroupsSection, {
          client: mockClient,
          organizationId: 'org-acme',
          permissions: [],
          members: [],
        }),
      ),
    );
    assert.match(groups, /Grupos/);
    assert.match(groups, /Nuevo grupo|Cargando grupos/);

    const roles = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(RolesSection, {
          client: mockClient,
          organizationId: 'org-acme',
          permissions: [],
          members: [],
        }),
      ),
    );
    assert.match(roles, /Roles/);
    assert.match(roles, /Cargando roles/);

    const applications = renderToStaticMarkup(
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        React.createElement(ApplicationsSection, {
          client: mockClient,
          organizationId: 'org-acme',
          permissions: [],
        }),
      ),
    );
    assert.match(applications, /Aplicaciones/);
    assert.match(applications, /Cargando aplicaciones/);
  });
});

describe('oidc screens', () => {
  it('renders consent and organization selection', () => {
    const consent = renderToStaticMarkup(
      React.createElement(ConsentScreen, {
        client: mockClient,
        requestId: 'request-1',
      }),
    );
    assert.match(consent, /Cargando autorización/);

    const organization = renderToStaticMarkup(
      React.createElement(OrganizationChoiceScreen, {
        client: mockClient,
        continueUrl: '/oauth2/authorize?client_id=demo',
      }),
    );
    assert.match(organization, /Cargando organizaciones/);
  });
});

describe('console accessibility', () => {
  it('has no critical or serious axe violations', async () => {
    const markup = renderToStaticMarkup(React.createElement(App, { client: mockClient }));
    const dom = new JSDOM(
      `<!doctype html><html lang="es"><head><title>NeoID</title></head><body>${markup}</body></html>`,
      { runScripts: 'outside-only', pretendToBeVisual: true, url: 'http://localhost/' },
    );
    dom.window.eval(axe.source);
    const results = await dom.window.axe.run(dom.window.document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
      rules: { 'color-contrast': { enabled: false } },
    });
    const blocking = results.violations.filter(
      (violation) => violation.impact === 'critical' || violation.impact === 'serious',
    );
    assert.equal(
      blocking.length,
      0,
      blocking.map((violation) => `${violation.id}: ${violation.help}`).join('\n'),
    );
    dom.window.close();
  });
});


describe('continue URL safety', () => {
  it('accepts only same-origin absolute paths', () => {
    assert.equal(safeContinue('/app/?x=1', 'https://id.example'), '/app/?x=1');
    assert.equal(safeContinue('/organizations', 'https://id.example'), '/organizations');
    for (const value of [
      '//evil.example',
      '/\\evil.example',
      '/%5Cevil.example',
      '/%09/evil.example',
      '/..//evil.example',
      '/%2e%2e/evil.example',
      'https://evil.example/',
      'javascript:alert(1)',
      '/\u0000evil.example',
    ]) {
      assert.equal(safeContinue(value, 'https://id.example'), null, value);
    }
  });
});


describe('role assignment diff', () => {
  it('grants and revokes against the original snapshot', () => {
    const catalog = [
      { id: 'a', key: 'a', name: 'A', description: '', isSystem: false, permissions: [] },
      { id: 'b', key: 'b', name: 'B', description: '', isSystem: false, permissions: [] },
      { id: 'c', key: 'c', name: 'C', description: '', isSystem: false, permissions: [] },
    ];
    const original = [catalog[0], catalog[1]];
    const pending = [catalog[1], catalog[2]];
    const diff = roleAssignmentDiff(original, pending, catalog);
    assert.deepEqual(diff.grant, ['c']);
    assert.deepEqual(diff.revoke, ['a']);
  });
});
