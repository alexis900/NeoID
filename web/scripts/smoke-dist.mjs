import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const root = join(process.cwd(), 'dist');
const index = await readFile(join(root, 'index.html'), 'utf8');
assert.match(index, /\/app\/assets\/[^"]+\.js/);

const types = new Map([
  ['.js', 'text/javascript'],
  ['.css', 'text/css'],
  ['.svg', 'image/svg+xml'],
  ['.json', 'application/json'],
]);

const server = createServer(async (request, response) => {
  const path = normalize(decodeURIComponent(request.url ?? '/')).replace(/^\/app\/?/, '/');
  const target = path === '/' ? join(root, 'index.html') : join(root, path);
  try {
    await stat(target);
    response.writeHead(200, {
      'content-type': types.get(extname(target)) ?? 'application/octet-stream',
    });
    response.end(await readFile(target));
  } catch {
    response.writeHead(200, { 'content-type': 'text/html' });
    response.end(index);
  }
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
try {
  const page = await fetch(`http://127.0.0.1:${port}/app/`);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /\/app\/assets\/[^"]+\.js/);
  const asset = html.match(/\/app\/assets\/[^"]+\.js/)?.[0];
  assert.ok(asset);
  const assetResponse = await fetch(`http://127.0.0.1:${port}${asset}`);
  assert.equal(assetResponse.status, 200);
  assert.match(assetResponse.headers.get('content-type') ?? '', /javascript/);
  console.log('production bundle smoke: ok');
} finally {
  server.close();
}
