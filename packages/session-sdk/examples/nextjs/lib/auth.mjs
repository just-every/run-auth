import 'server-only';
import { randomBytes } from 'node:crypto';
import * as oidc from 'openid-client';

function origin(value, name) {
  const url = new URL(value);
  if (url.origin !== value ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost'))) {
    throw new Error(name + ' must be an HTTPS origin or an HTTP localhost origin');
  }
  return url;
}

export function settings() {
  const issuer = origin(process.env.AUTH_ISSUER, 'AUTH_ISSUER');
  const app = origin(process.env.APP_ORIGIN, 'APP_ORIGIN');
  const clientId = process.env.AUTH_CLIENT_ID;
  const secret = process.env.AUTH_CLIENT_SECRET;
  if (!clientId || !secret || issuer.origin === app.origin) {
    throw new Error('Configure the Auth client and distinct Auth and app origins');
  }
  return { issuer, app, clientId, secret, callback: new URL('/auth/callback', app) };
}

let discovery;
export function configuration({ issuer, clientId, secret }) {
  discovery ??= oidc.discovery(issuer, clientId, {}, oidc.ClientSecretBasic(secret), {
    execute: issuer.protocol === 'http:'
      ? [oidc.allowInsecureRequests, oidc.enableNonRepudiationChecks]
      : [oidc.enableNonRepudiationChecks],
    [oidc.customFetch]: (url, options) => fetch(url, { ...options, cache: 'no-store' }),
  }).then(config => {
    const metadata = config.serverMetadata();
    for (const [field, path] of Object.entries({
      authorization_endpoint: '/oidc/authorize',
      token_endpoint: '/oidc/token',
      userinfo_endpoint: '/oidc/userinfo',
      jwks_uri: '/oidc/jwks',
      end_session_endpoint: '/oidc/logout',
    })) {
      if (metadata[field] !== new URL(path, issuer).href) {
        throw new Error('Unexpected Auth discovery metadata');
      }
    }
    return config;
  }).catch(error => {
    discovery = undefined;
    throw error;
  });
  return discovery;
}

export const transactionSeconds = 600;

// Route handlers and pages share one server process. Cookies hold opaque IDs;
// the verifier and tokens stay in memory and disappear when the process stops.
const storeKey = Symbol.for('runeditrun.auth.nextjs.quickstart');
const { transactions, sessions } = globalThis[storeKey] ??= {
  transactions: new Map(),
  sessions: new Map(),
};

function save(store, value, seconds) {
  const now = Date.now();
  for (const [id, entry] of store) {
    if (entry.expires <= now) store.delete(id);
  }
  if (store.size >= 1000) throw new Error('Session store is full');
  const id = randomBytes(32).toString('base64url');
  store.set(id, { value, expires: now + seconds * 1000 });
  return id;
}

function read(store, id) {
  const entry = store.get(id);
  if (entry && entry.expires > Date.now()) return entry.value;
  store.delete(id);
}

export function beginTransaction(previous, transaction) {
  transactions.delete(previous);
  return save(transactions, transaction, transactionSeconds);
}

export function takeTransaction(id) {
  const transaction = read(transactions, id);
  transactions.delete(id);
  return transaction;
}

export function beginSession(previous, session, seconds) {
  const id = save(sessions, session, seconds);
  sessions.delete(previous);
  return id;
}

export const endSession = id => sessions.delete(id);

export async function currentEmployee(id) {
  const session = read(sessions, id);
  if (!session) return null;
  const config = await configuration(settings());
  // UserInfo checks the active Auth session, person and app assignment.
  let employee;
  try {
    employee = await oidc.fetchUserInfo(config, session.accessToken, session.subject);
  } catch (error) {
    if (error instanceof oidc.WWWAuthenticateChallengeError && error.status === 401) {
      endSession(id);
      return null;
    }
    throw error;
  }
  return read(sessions, id) === session &&
    employee.email_verified === true && typeof employee.email === 'string' ? employee : null;
}

export function sessionCookies(app) {
  const secure = app.protocol === 'https:';
  return {
    transaction: secure ? '__Host-auth-nextjs-transaction' : 'auth-nextjs-transaction',
    session: secure ? '__Host-auth-nextjs-session' : 'auth-nextjs-session',
    options: { httpOnly: true, secure, sameSite: 'lax', path: '/' },
  };
}
