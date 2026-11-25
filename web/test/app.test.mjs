import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const require = createRequire(import.meta.url);
const axe = require('axe-core');

let server;
let App;
let LoginScreen;
let MembersSection;
let mockClient;

before(async () => {
  server = await createServer({
    configFile: new URL('../vite.config.ts', import.meta.url).pathname,
    root: new URL('..', import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: 'custom',
  });
  ({ App, LoginScreen } = await server.ssrLoadModule('./src/App.tsx'));
  ({ MembersSection } = await server.ssrLoadModule('./src/App.tsx'));
  ({ mockClient } = await server.ssrLoadModule('./src/api/mock.ts'));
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
          { id: '1', name: 'Ada', email: 'ada@acme.test', status: 'active' },
          { id: '2', name: 'Alan', email: 'alan@acme.test', status: 'invited' },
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
