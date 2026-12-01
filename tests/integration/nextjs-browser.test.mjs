import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { cp, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test } from 'node:test';
import { chromium, expect } from '@playwright/test';
import { openApp } from './runtime.mjs';
import { requestRefreshSignIn } from './helpers/refresh-signin.mjs';

const run = promisify(execFile);
const example = fileURLToPath(new URL('../../packages/session-sdk/examples/nextjs/', import.meta.url));
const cache = fileURLToPath(new URL('../../.cache/', import.meta.url));
const employeeEmail = 'erin@northwind.example.com';

async function webApp(t) {
  await mkdir(cache, { recursive: true });
  const directory = await mkdtemp(join(cache, 'auth-nextjs-'));
  let server;
  t.after(async () => {
    if (server && server.exitCode === null && server.signalCode === null) {
      const exited = once(server, 'exit');
      server.kill();
      await exited;
    }
    await rm(directory, { recursive: true, force: true });
  });
  await Promise.all(['app', 'lib', 'next.config.mjs', 'package.json', 'package-lock.json'].map(
    file => cp(join(example, file), join(directory, file), { recursive: true }),
  ));
  const socket = createServer();
  await new Promise(resolve => socket.listen(0, '127.0.0.1', resolve));
  const port = socket.address().port;
  await new Promise(resolve => socket.close(resolve));
  const origin = 'http://localhost:' + port;
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    CI: 'true',
    NEXT_TELEMETRY_DISABLED: '1',
  };
  const build = async () => {
    const options = { cwd: directory, env, signal: t.signal };
    const network = Object.fromEntries(Object.entries(process.env).filter(([name]) =>
      /^(https?_proxy|no_proxy|node_extra_ca_certs)$/i.test(name),
    ));
    await run('npm', ['ci', '--no-audit', '--no-fund'], { ...options, env: { ...env, ...network } });
    await run('npm', ['run', 'build'], options);
  };
  const start = async config => {
    server = spawn(process.execPath,
      ['node_modules/next/dist/bin/next', 'start', '--hostname', '127.0.0.1', '--port', String(port)],
      { cwd: directory, env: { ...env, ...config, APP_ORIGIN: origin }, stdio: 'ignore' });
    await once(server, 'spawn');
    await expect.poll(async () => {
      assert.equal(server.exitCode, null, 'Next.js stays running');
      try {
        return (await fetch(origin, { signal: AbortSignal.timeout(1000) })).status;
      } catch {
        return 0;
      }
    }, { timeout: 15000 }).toBe(200);
  };
  return { origin, build, start };
}

async function emailSignIn(app, page, address) {
  await page.getByLabel('Email address', { exact: true }).fill(address);
  const link = await requestRefreshSignIn(app, page, address);
  await page.goto(link.href);
  await page.getByRole('button', { name: 'Continue to Auth' }).click();
}

test('the Next.js quickstart refuses a wrong callback state, signs in an assigned employee and requires sign-in after logout',
  { timeout: 420000 }, async t => {
    const app = await openApp();
    t.after(() => app.close());
    await app.claim();

    // Publish the fresh keys through the public door and honor their advertised cache lifetime.
    const keys = await app.get('/oidc/jwks');
    assert.equal(keys.status, 200);
    await keys.json();
    const cacheSeconds = Number(keys.headers.get('cache-control')?.match(/\bmax-age=(\d+)/)?.[1]);
    assert.ok(cacheSeconds > 0);
    const useAfter = Date.now() + cacheSeconds * 1000;

    const next = await webApp(t);
    const browser = await chromium.launch({
      headless: true,
      args: ['--use-mock-keychain', '--password-store=basic'],
      executablePath: process.env.AUTH_CHROMIUM || undefined,
    });
    t.after(() => browser.close());
    const ownerContext = await browser.newContext();
    const owner = await ownerContext.newPage();
    const cdp = await ownerContext.newCDPSession(owner);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    } });
    const post = async (path, data, status) => {
      const result = await ownerContext.request.post(app.origin + '/api/auth/' + path,
        { data, headers: { origin: app.origin } });
      assert.equal(result.status(), status, path);
      return result.json();
    };

    await next.build();
    await owner.goto(app.origin + '/signin?returnTo=%2Fsetup');
    await emailSignIn(app, owner, app.vars.OWNER_EMAIL);
    await expect(owner).toHaveURL(app.origin + '/setup');
    await owner.getByRole('checkbox').check();
    await owner.getByRole('button', { name: 'Finish setup' }).click();
    await expect(owner).toHaveURL(app.origin + '/app');
    await owner.goto(app.origin + '/app/methods');
    const enrolled = owner.waitForResponse(response => response.url().endsWith('/passkeys/register/verify'));
    await owner.getByRole('button', { name: 'Register a passkey' }).click();
    assert.equal((await enrolled).status(), 200);
    const employee = await post('directory/onboard', {
      email: employeeEmail, name: 'Erin Park', kind: 'employee', set: {},
    }, 201);
    const client = await post('oidc-apps/create', {
      name: 'Next.js quickstart',
      authMethod: 'client_secret_basic',
      requirePkce: true,
      redirectUris: next.origin + '/auth/callback',
      postLogoutRedirectUris: next.origin + '/?status=signed-out',
    }, 201);
    await next.start({
      AUTH_ISSUER: app.origin, AUTH_CLIENT_ID: client.clientId, AUTH_CLIENT_SECRET: client.clientSecret,
    });

    const page = await browser.newPage();
    const signIn = () => page.getByRole('link', { name: 'Sign in with Auth' }).click();
    const requireSignIn = async () => {
      await page.goto(next.origin + '/protected');
      await expect(page.getByRole('status')).toHaveText('Sign in to open the employee page.');
      await expect(page.getByRole('heading', { name: 'Employee page' })).toHaveCount(0);
    };
    await requireSignIn();
    await signIn();
    await emailSignIn(app, page, employeeEmail);
    await expect(page.getByRole('status')).toContainText('Auth refused access.');
    const assignment = {
      appId: client.id, principalType: 'person', principalId: employee.id,
    };
    assert.equal((await post('company-apps/assign', assignment, 200)).changed, true);

    // Stop at Auth's real redirect so the browser sends only the altered callback.
    // Page requests share the browser's transaction and Auth session cookies.
    const started = await page.request.get(next.origin + '/auth/signin', { maxRedirects: 0 });
    assert.equal(started.status(), 303);
    const authorize = new URL(started.headers().location);
    assert.equal(authorize.origin, app.origin);
    const authorized = await page.request.get(authorize.href, { maxRedirects: 0 });
    assert.equal(authorized.status(), 302);
    const callback = new URL(authorized.headers().location);
    assert.equal(callback.origin, next.origin);
    assert.equal(callback.pathname, '/auth/callback');
    assert.ok(callback.searchParams.has('code') && callback.searchParams.has('state'), 'Auth issued a real callback');
    callback.searchParams.set('state', 'wrong-state');
    await page.goto(callback.href);
    await expect(page.getByRole('status')).toContainText('Sign-in refused.');
    await requireSignIn();

    if (useAfter > Date.now()) {
      t.diagnostic('Waiting for the fresh Auth signing keys to mature');
      await delay(useAfter - Date.now(), undefined, { signal: t.signal });
    }
    // An assigned employee must be able to start with a clean browser profile.
    await page.context().clearCookies();
    await signIn();
    await emailSignIn(app, page, employeeEmail);
    await expect(page).toHaveURL(next.origin + '/protected');
    await expect(page.getByRole('heading', { name: 'Employee page' })).toBeVisible();
    await expect(page.getByText('Signed in as ' + employeeEmail)).toBeVisible();
    const refreshed = await page.reload();
    assert.match(refreshed.headers()['cache-control'], /no-store/);
    await expect(page.getByText('Signed in as ' + employeeEmail)).toBeVisible();

    assert.equal((await post('company-apps/unassign', assignment, 200)).changed, true);
    await requireSignIn();
    assert.equal((await post('company-apps/assign', assignment, 200)).changed, true);
    await requireSignIn();
    await signIn();
    await expect(page).toHaveURL(next.origin + '/protected');
    await expect(page.getByText('Signed in as ' + employeeEmail)).toBeVisible();

    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByRole('heading', { name: 'Sign out of Auth?' })).toBeVisible();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page).toHaveURL(next.origin + '/?status=signed-out');
    await expect(page.getByRole('status')).toHaveText('You are signed out.');
    await requireSignIn();
    await signIn();
    await expect(page.getByLabel('Email address', { exact: true })).toBeVisible();
    assert.equal(new URL(page.url()).origin, app.origin);
  });
