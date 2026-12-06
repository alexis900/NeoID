import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import { renderToStaticMarkup as renderRaw } from 'react-dom/server';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const CODES = Array.from({ length: 10 }, (_, index) => `CODE-${index + 1}-ABCD`);

let server;
let RecoveryCodesPanel;
let copyRecoveryCodes;
let downloadRecoveryCodes;
let I18nProvider;

function renderToStaticMarkup(element) {
  return renderRaw(React.createElement(I18nProvider, { locale: 'es' }, element));
}

before(async () => {
  const dom = new JSDOM(
    '<!doctype html><html lang="es"><body><div id="root"></div></body></html>',
    { url: 'https://neo.test/', pretendToBeVisual: true },
  );
  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: dom.window.navigator,
  });
  globalThis.Blob = dom.window.Blob;
  globalThis.URL = dom.window.URL;
  globalThis.HTMLAnchorElement = dom.window.HTMLAnchorElement;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  server = await createServer({
    configFile: new URL('../vite.config.ts', import.meta.url).pathname,
    root: new URL('..', import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: 'custom',
  });
  ({ RecoveryCodesPanel, copyRecoveryCodes, downloadRecoveryCodes } =
    await server.ssrLoadModule('./src/RecoveryCodes.tsx'));
  ({ I18nProvider } = await server.ssrLoadModule('./src/i18n.tsx'));
});

after(async () => {
  await server?.close();
});

function buttonWithText(container, text) {
  return [...container.querySelectorAll('button')].find((button) =>
    button.textContent?.includes(text),
  );
}

async function mount(props) {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(
      React.createElement(
        I18nProvider,
        { locale: 'es' },
        React.createElement(RecoveryCodesPanel, props),
      ),
    );
  });
  return { container, root };
}

describe('recovery codes panel', () => {
  it('renders every code once and warns that they are one-time', () => {
    const html = renderToStaticMarkup(
      React.createElement(RecoveryCodesPanel, {
        codes: CODES,
        onConfirm() {},
      }),
    );
    for (const code of CODES) {
      assert.equal(html.split(code).length - 1, 1, code);
    }
    assert.match(html, /Guárdalos ahora/);
    assert.match(html, /No se volverán a mostrar/);
    assert.match(html, /Copiar códigos/);
    assert.match(html, /Descargar códigos/);
  });

  it('handles an empty response without showing a misleading confirmation', () => {
    const html = renderToStaticMarkup(
      React.createElement(RecoveryCodesPanel, {
        codes: [],
        onConfirm() {},
      }),
    );
    assert.match(html, /no se pudieron mostrar los códigos/);
    assert.doesNotMatch(html, /He guardado los códigos/);
  });

  it('requires explicit acknowledgement before confirming', async () => {
    let confirmed = 0;
    const { container, root } = await mount({
      codes: CODES,
      onConfirm() {
        confirmed += 1;
      },
    });
    const checkbox = container.querySelector('input[type="checkbox"]');
    assert.ok(checkbox);
    const confirm = buttonWithText(container, 'Continuar');
    assert.ok(confirm);
    assert.equal(confirm.disabled, true);
    await act(async () => {
      checkbox.click();
    });
    assert.equal(confirm.disabled, false);
    await act(async () => {
      confirm.click();
    });
    assert.equal(confirmed, 1);
    await act(async () => root.unmount());
  });

  it('copies and downloads without persisting the codes', async () => {
    let copied = '';
    Object.defineProperty(globalThis.navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (value) => {
          copied = value;
        },
      },
    });
    let downloaded = null;
    let revoked = false;
    globalThis.URL.createObjectURL = (blob) => {
      downloaded = blob;
      return 'blob:codes';
    };
    globalThis.URL.revokeObjectURL = () => {
      revoked = true;
    };
    globalThis.HTMLAnchorElement.prototype.click = function click() {};

    assert.equal(await copyRecoveryCodes(CODES), true);
    assert.equal(copied, CODES.join('\n'));
    assert.equal(downloadRecoveryCodes(CODES), true);
    assert.ok(downloaded);
    assert.equal(downloaded.type, 'text/plain;charset=utf-8');
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(revoked, true);
    assert.equal(globalThis.window.localStorage.length, 0);
    assert.equal(globalThis.window.sessionStorage.length, 0);
  });

  it('warns before unloading while the codes are visible', async () => {
    const { root } = await mount({ codes: CODES, onConfirm() {} });
    const event = new globalThis.window.Event('beforeunload', {
      cancelable: true,
    });
    globalThis.window.dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
    await act(async () => root.unmount());
  });
});
