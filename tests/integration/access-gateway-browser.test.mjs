import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {fileURLToPath} from 'node:url';
import {test} from 'node:test';
import {chromium} from '@playwright/test';
import {passkeyPerson} from '../auth/agents-helpers.mjs';
import {emailSession, openRuntime} from '../auth/runtime.mjs';

const CALLBACK = '/_auth/callback';

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

async function httpEdge(t, handler) {
  const server = createServer((request, response) => {
    handler(request, response).catch(() => response.writeHead(500).end());
  });
  const port = await listen(server);
  t.after(() => new Promise(resolve => server.close(resolve)));
  return port;
}

async function gatewayCommand(t, env) {
  const entry = fileURLToPath(new URL('../../connectors/access-gateway/serve.mjs', import.meta.url));
  const child = spawn(process.execPath, [entry], {
    env: {...process.env, ...env}, stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exited = once(child, 'exit');
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
  });
  const ready = once(child.stdout, 'data').then(([data]) => String(data).trim());
  assert.equal(await Promise.race([ready, exited]), 'Auth access gateway ready');
}

async function signInBrowser(browser, issuer, session) {
  const context = await browser.newContext();
  const separator = session.indexOf('=');
  await context.addCookies([{
    name: session.slice(0, separator), value: session.slice(separator + 1), url: issuer,
    httpOnly: true, sameSite: 'Lax',
  }]);
  return context;
}

test('launcher opens a private app through the gateway with live assignment and verified identity', {timeout: 60_000}, async t => {
  const auth = await openRuntime();
  t.after(() => auth.close());
  auth.local = true;

  // Expose the seed's real Auth runtime and its D1 state over loopback HTTP.
  let userInfoAvailable = true;
  const authPort = await httpEdge(t, async (request, response) => {
    if (!userInfoAvailable && request.url === '/oidc/userinfo') {
      response.writeHead(503).end();
      return;
    }
    let body = '';
    for await (const chunk of request) body += chunk;
    const options = {method: request.method, headers: request.headers};
    if (body) options.form = new URLSearchParams(body);
    auth.now = Date.now();
    const result = await auth.call(request.url, options);
    const headers = Object.fromEntries(result.headers);
    if (headers['set-cookie']) headers['set-cookie'] = result.headers.getSetCookie();
    response.writeHead(result.status, headers).end(Buffer.from(await result.arrayBuffer()));
  });
  auth.origin = `http://localhost:${authPort}`;
  auth.now = Date.now();
  const owner = await passkeyPerson(auth, 'owner', 'owner@example.com', 'owner');
  await auth.person('ada', 'ada@example.com');
  await auth.person('bob', 'bob@example.com');
  const ada = await emailSession(auth, 'ada@example.com');
  const bob = await emailSession(auth, 'bob@example.com');
  assert.equal((await auth.call('/.well-known/openid-configuration')).status, 200);
  // Advance key publication as the OIDC suite does, while keeping browser time real.
  await auth.db.prepare('UPDATE auth_signing_keys SET use_after=?').bind(auth.now - 1).run();

  const requests = [];
  const fixturePort = await httpEdge(t, async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    requests.push({path: request.url, headers: request.headers, body});
    response.writeHead(200, {'content-type': 'text/plain', 'cache-control': 'public, max-age=600'});
    response.end('Signed in as ' + request.headers['x-auth-email']);
  });
  const probe = createServer();
  const gatewayPort = await listen(probe);
  await new Promise(resolve => probe.close(resolve));
  const gateway = `http://127.0.0.1:${gatewayPort}`;
  const destination = gateway + '/reports?year=2026';
  const admin = (path, data) => auth.call('/api/auth/' + path, {method: 'POST', data, cookie: owner.cookie});
  const created = await admin('oidc-apps/create', {
    name: 'Private reports', authMethod: 'client_secret_basic', requirePkce: true,
    launchUrl: destination, redirectUris: gateway + CALLBACK,
  });
  assert.equal(created.status, 201);
  const app = await created.json();
  const assignment = {appId: app.id, principalType: 'person', principalId: 'ada'};
  assert.equal((await admin('company-apps/assign', assignment)).status, 200);
  await gatewayCommand(t, {
    AUTH_GATEWAY_PORT: String(gatewayPort), AUTH_GATEWAY_ORIGIN: gateway,
    AUTH_GATEWAY_ISSUER: auth.origin, AUTH_GATEWAY_TARGET: `http://127.0.0.1:${fixturePort}`,
    AUTH_GATEWAY_CLIENT_ID: app.clientId, AUTH_GATEWAY_CLIENT_SECRET: app.clientSecret,
  });

  const browser = await chromium.launch({headless: true, executablePath: process.env.AUTH_CHROMIUM || undefined});
  t.after(() => browser.close());
  const employee = await signInBrowser(browser, auth.origin, ada);
  const page = await employee.newPage();
  const attackerHeaders = {
    'X-Auth-Email': 'forged@example.com', 'X_Auth_Email': 'another@example.com',
    'X-Auth-Subject': 'forged', 'X-Auth-Name': 'Forged',
    'X-Auth-Role': 'owner', 'X-Forwarded-User': 'owner', 'Remote-User': 'owner',
    Authorization: 'Bearer browser-supplied',
  };
  await employee.setExtraHTTPHeaders(attackerHeaders);

  const unassigned = await signInBrowser(browser, auth.origin, bob);
  assert.equal((await (await unassigned.newPage()).goto(destination)).status(), 403);
  assert.equal(requests.length, 0);

  const launched = await page.goto(auth.origin + '/api/auth/launcher/open?id=' + app.id);
  assert.equal(launched.status(), 200, await launched.text());
  assert.equal(page.url(), destination);
  const sent = await launched.request().allHeaders();
  assert.equal(sent['x-auth-email'], attackerHeaders['X-Auth-Email']);
  assert.equal(sent.x_auth_email, attackerHeaders.X_Auth_Email);
  assert.equal(await launched.text(), 'Signed in as ada@example.com');
  assert.equal(launched.headers()['cache-control'], 'private, no-store');
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, '/reports?year=2026');
  assert.equal(requests[0].headers['x-auth-email'], 'ada@example.com');
  assert.equal(requests[0].headers['x-auth-name'], 'ada');
  assert.match(requests[0].headers['x-auth-subject'], /^[A-Za-z0-9_-]{43}$/);
  for (const name of ['x_auth_email', 'x-auth-role', 'x-forwarded-user', 'remote-user', 'cookie', 'authorization']) {
    assert.equal(requests[0].headers[name], undefined, name);
  }

  const posted = await page.evaluate(async () => (await fetch('/save?draft=1', {
    method: 'POST', body: 'draft=hello',
  })).status);
  assert.equal(posted, 200);
  assert.equal(requests[1].path, '/save?draft=1');
  assert.equal(requests[1].body, 'draft=hello');
  assert.equal(requests[1].headers['x-auth-email'], 'ada@example.com');

  userInfoAvailable = false;
  assert.equal((await page.goto(destination)).status(), 503, 'a UserInfo outage fails closed');
  assert.equal(requests.length, 2);
  userInfoAvailable = true;

  assert.equal((await admin('company-apps/unassign', assignment)).status, 200);
  assert.equal((await auth.call('/api/auth/me', {cookie: ada})).status, 200, 'employee remains signed in to Auth');
  const refused = await page.goto(destination);
  assert.equal(refused.status(), 403);
  assert.equal(await refused.text(), 'Auth no longer grants access to this app.');
  assert.equal(requests.length, 2, 'the next request never reaches the fixture');
});
