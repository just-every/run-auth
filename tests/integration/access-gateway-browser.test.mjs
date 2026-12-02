import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {fileURLToPath} from 'node:url';
import {test} from 'node:test';
import {chromium} from '@playwright/test';
import {organizationDatabase} from '../../src/auth/tenancy/storage.mjs';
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

async function registerGateway(t, {issuer, target, admin, personId, name}) {
  const probe = createServer();
  const port = await listen(probe);
  await new Promise(resolve => probe.close(resolve));
  const origin = `http://127.0.0.1:${port}`;
  const destination = origin + '/reports?year=2026';
  const created = await admin('oidc-apps/create', {
    name, authMethod: 'client_secret_basic', requirePkce: true,
    launchUrl: destination, redirectUris: origin + CALLBACK,
  });
  assert.equal(created.status, 201);
  const app = await created.json();
  const assignment = {appId: app.id, principalType: 'person', principalId: personId};
  assert.equal((await admin('company-apps/assign', assignment)).status, 200);
  await gatewayCommand(t, {
    AUTH_GATEWAY_PORT: String(port), AUTH_GATEWAY_ORIGIN: origin, AUTH_GATEWAY_ISSUER: issuer,
    AUTH_GATEWAY_TARGET: target, AUTH_GATEWAY_CLIENT_ID: app.clientId,
    AUTH_GATEWAY_CLIENT_SECRET: app.clientSecret,
  });
  return {appId: app.id, assignment, destination};
}

async function signInBrowser(context, origin, session) {
  const separator = session.indexOf('=');
  await context.addCookies([{
    name: session.slice(0, separator), value: session.slice(separator + 1), url: origin,
    httpOnly: true, sameSite: 'Lax',
  }]);
}

async function passkeySession(browser, origin, session, issuerPath = '') {
  const context = await browser.newContext();
  try {
    await signInBrowser(context, origin, session);
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    }});
    await page.goto(origin + issuerPath + '/.well-known/openid-configuration');
    const status = await page.evaluate(async base => {
      const post = (path, data) => fetch(base + '/auth/passkeys/register/' + path, {
        method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(data),
      });
      const offered = await post('options', {});
      if (!offered.ok) return offered.status;
      const {options, transaction} = await offered.json();
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
      const credential = await navigator.credentials.create({publicKey});
      return (await post('verify', {transaction, response: credential.toJSON()})).status;
    }, issuerPath);
    assert.equal(status, 200);
    const name = session.slice(0, session.indexOf('='));
    const cookie = (await context.cookies(origin)).find(value => value.name === name);
    assert.ok(cookie, 'passkey enrollment supplies an Auth session');
    return `${name}=${cookie.value}`;
  } finally {
    await context.close();
  }
}

test('launcher opens a private app through the gateway with live assignment and verified identity', {timeout: 60_000}, async t => {
  const auth = await openRuntime();
  t.after(() => auth.close());
  auth.local = true;
  auth.realOutbox = true;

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
    if (body && request.headers['content-type']?.startsWith('application/json')) {
      options.data = JSON.parse(body);
    } else if (body) {
      options.form = new URLSearchParams(body);
    }
    auth.now = Date.now();
    const result = await auth.call(request.url, options);
    const headers = Object.fromEntries(result.headers);
    if (headers['set-cookie']) headers['set-cookie'] = result.headers.getSetCookie();
    response.writeHead(result.status, headers).end(Buffer.from(await result.arrayBuffer()));
  });
  auth.origin = `http://localhost:${authPort}`;
  auth.now = Date.now();
  const browser = await chromium.launch({headless: true, executablePath: process.env.AUTH_CHROMIUM || undefined});
  t.after(() => browser.close());
  await auth.person('owner', 'owner@example.com', 'owner');
  const owner = await passkeySession(browser, auth.origin, await emailSession(auth, 'owner@example.com'));
  await auth.person('ada', 'ada@example.com');
  await auth.person('bob', 'bob@example.com');
  const ada = await emailSession(auth, 'ada@example.com');
  const bob = await emailSession(auth, 'bob@example.com');
  assert.equal((await auth.call('/.well-known/openid-configuration')).status, 200);
  // Advance key publication as the OIDC suite does, while keeping browser time real.
  await auth.db.prepare('UPDATE auth_signing_keys SET use_after=?').bind(auth.now - 1).run();

  const post = (data, cookie) => ({method: 'POST', data, cookie});
  const admin = (path, data) => auth.call('/api/auth/' + path, post(data, owner));
  const created = await admin('organizations/create', {name: 'Other employer'});
  assert.equal(created.status, 201);
  const {id: orgId} = await created.json();
  const orgPath = '/org/' + orgId;
  const org = {...auth, call: (path, options) => auth.call(orgPath + path, options)};
  const otherOwner = await passkeySession(browser, auth.origin, await emailSession(org, 'owner@example.com'), orgPath);
  const otherAdmin = (path, data) => org.call('/api/auth/' + path, post(data, otherOwner));
  const invited = await otherAdmin('organizations/invite', {email: 'ada@example.com', name: 'Ada at other employer'});
  assert.equal(invited.status, 201);
  const otherAda = await emailSession(org, 'ada@example.com');
  const otherPerson = (await (await org.call('/api/auth/me', {cookie: otherAda})).json()).user;
  assert.equal((await org.call('/.well-known/openid-configuration')).status, 200);
  const {db: otherDb} = await organizationDatabase(auth.db, orgId);
  await otherDb.prepare('UPDATE auth_signing_keys SET use_after=?').bind(auth.now - 1).run();

  const requests = [];
  const fixturePort = await httpEdge(t, async (request, response) => {
    if (request.url === '/favicon.ico') return response.writeHead(204).end();
    let body = '';
    for await (const chunk of request) body += chunk;
    requests.push({path: request.url, headers: request.headers, body});
    response.writeHead(200, {
      'content-type': 'text/plain', 'cache-control': 'public, max-age=600',
      'cdn-cache-control': 'public, max-age=600', 'surrogate-control': 'max-age=600',
    });
    response.end('Signed in as ' + request.headers['x-auth-email']);
  });
  const otherRequests = [];
  const otherFixturePort = await httpEdge(t, async (request, response) => {
    if (request.url === '/favicon.ico') return response.writeHead(204).end();
    otherRequests.push(request.headers);
    response.writeHead(200, {'content-type': 'text/plain'}).end('Other employer reports');
  });
  const {appId, assignment, destination} = await registerGateway(t, {
    issuer: auth.origin, target: `http://127.0.0.1:${fixturePort}`,
    admin, personId: 'ada', name: 'Private reports',
  });
  const otherGateway = await registerGateway(t, {
    issuer: auth.origin + orgPath, target: `http://127.0.0.1:${otherFixturePort}`,
    admin: otherAdmin, personId: otherPerson.id, name: 'Other employer reports',
  });

  const employee = await browser.newContext();
  await signInBrowser(employee, auth.origin, ada);
  const page = await employee.newPage();
  const attackerHeaders = {
    'X-Auth-Email': 'forged@example.com', 'X_Auth_Email': 'another@example.com',
    'X-Auth-Subject': 'forged', 'X-Auth-Name': 'Forged',
    'X-Auth-Role': 'owner', 'X-Forwarded-User': 'owner', 'Remote-User': 'owner',
    Authorization: 'Bearer browser-supplied',
  };
  await employee.setExtraHTTPHeaders(attackerHeaders);

  const unassigned = await browser.newContext();
  await signInBrowser(unassigned, auth.origin, bob);
  assert.equal((await (await unassigned.newPage()).goto(destination)).status(), 403);
  assert.equal(requests.length, 0);

  const launched = await page.goto(auth.origin + '/api/auth/launcher/open?id=' + appId);
  assert.equal(launched.status(), 200, await launched.text());
  assert.equal(page.url(), destination);
  const sent = await launched.request().allHeaders();
  assert.equal(sent['x-auth-email'], attackerHeaders['X-Auth-Email']);
  assert.equal(sent.x_auth_email, attackerHeaders.X_Auth_Email);
  assert.equal(await launched.text(), 'Signed in as ada@example.com');
  assert.equal(launched.headers()['cache-control'], 'private, no-store');
  assert.equal(launched.headers()['cdn-cache-control'], undefined);
  assert.equal(launched.headers()['surrogate-control'], undefined);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, '/reports?year=2026');
  assert.equal(requests[0].headers['x-auth-email'], 'ada@example.com');
  assert.equal(requests[0].headers['x-auth-name'], 'ada');
  assert.match(requests[0].headers['x-auth-subject'], /^[A-Za-z0-9_-]{43}$/);
  for (const name of ['x_auth_email', 'x-auth-role', 'x-forwarded-user', 'remote-user', 'cookie', 'authorization']) {
    assert.equal(requests[0].headers[name], undefined, name);
  }

  // These gateway URLs share a browser hostname. A session from the first
  // employer must leave the second gateway at the start of its own OIDC flow.
  const otherStart = await employee.request.get(otherGateway.destination, {maxRedirects: 0});
  assert.equal(otherStart.status(), 302);
  assert.equal(new URL(otherStart.headers().location).pathname, orgPath + '/oidc/authorize');
  assert.equal(otherRequests.length, 0);
  await signInBrowser(employee, auth.origin, otherAda);
  const otherPage = await employee.newPage();
  const otherOpened = await otherPage.goto(auth.origin + orgPath + '/api/auth/launcher/open?id=' + otherGateway.appId);
  assert.equal(otherOpened.status(), 200);
  assert.equal(otherRequests.length, 1);
  assert.equal(otherRequests[0]['x-auth-email'], 'ada@example.com');
  assert.notEqual(otherRequests[0]['x-auth-subject'], requests[0].headers['x-auth-subject']);
  assert.equal(otherRequests[0].cookie, undefined);

  const posted = await page.evaluate(async () => (await fetch('/save?draft=1', {
    method: 'POST', body: 'draft=hello',
  })).status);
  assert.equal(posted, 200);
  assert.equal(requests[1].path, '/save?draft=1');
  assert.equal(requests[1].body, 'draft=hello');
  assert.equal(requests[1].headers['x-auth-email'], 'ada@example.com');
  assert.equal(requests[1].headers.cookie, undefined);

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
  assert.equal((await otherPage.goto(otherGateway.destination)).status(), 200);
  assert.equal(otherRequests.length, 2, 'the other employer keeps its independent assignment');
});
