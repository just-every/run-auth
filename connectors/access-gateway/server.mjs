import {createHash, randomBytes} from 'node:crypto';
import {createServer, request as httpRequest} from 'node:http';
import {request as httpsRequest} from 'node:https';
import {pipeline} from 'node:stream';
import * as oidc from 'openid-client';

export const CALLBACK_PATH = '/_auth/callback';
const LOGIN_SECONDS = 900;
const SESSION_SECONDS = 300;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);
const SHARED_CACHE_HEADERS = ['cdn-cache-control', 'cloudflare-cdn-cache-control', 'surrogate-control'];

const random = () => randomBytes(32).toString('base64url');
const loopback = url => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);

function configuredUrl(value, {issuer = false, privateUpstream = false} = {}) {
  const url = new URL(value);
  const allowed = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (privateUpstream || loopback(url)));
  if (!allowed || url.username || url.password || url.search || url.hash ||
      (!issuer && url.pathname !== '/')) {
    throw new Error('invalid_gateway_url');
  }
  return url;
}

function cookieValue(header, name) {
  const values = (header || '').split(';').map(part => part.trim())
    .filter(part => part.startsWith(name + '='));
  return values.length === 1 ? values[0].slice(name.length + 1) : undefined;
}

function gatewayCookie(part) {
  const name = part.split('=', 1)[0].trim();
  return name.startsWith('auth-gateway-') || name.startsWith('__Host-auth-gateway-');
}

function setCookie(name, value, age, secure) {
  return `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
}

function expiringStore(limit) {
  const entries = new Map();
  function remove(key) {
    clearTimeout(entries.get(key)?.timer);
    entries.delete(key);
  }
  return {
    get(key) {
      const entry = entries.get(key);
      if (entry && entry.expires > Date.now()) return entry;
      remove(key);
    },
    delete: remove,
    add(key, entry) {
      if (entries.size >= limit) {
        const now = Date.now();
        for (const [id, value] of entries) {
          if (value.expires <= now) remove(id);
        }
      }
      if (entries.size >= limit) return false;
      const timer = setTimeout(() => remove(key), entry.expires - Date.now()).unref();
      entries.set(key, {...entry, timer});
      return true;
    },
  };
}

function reply(response, status, message, headers = {}) {
  response.writeHead(status, {
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'content-type': 'text/plain; charset=utf-8',
    ...headers,
  });
  response.end(message);
}

function endToEnd(headers) {
  const named = new Set((headers.connection || '').toLowerCase().split(',').map(value => value.trim()));
  return Object.fromEntries(Object.entries(headers)
    .filter(([name]) => !HOP_HEADERS.has(name) && !named.has(name)));
}

function proxy(request, response, url, upstream, identity) {
  const headers = endToEnd(request.headers);
  for (const name of Object.keys(headers)) {
    // Some upstream servers normalize underscores to hyphens.
    const normalized = name.replaceAll('_', '-');
    if (normalized.startsWith('x-auth-') || normalized.startsWith('x-forwarded-') ||
        ['authorization', 'forwarded', 'host', 'remote-user', 'x-remote-user', 'x-real-ip'].includes(normalized)) {
      delete headers[name];
    }
  }
  if (headers.cookie) {
    const appCookies = headers.cookie.split(';').map(part => part.trim())
      .filter(part => !gatewayCookie(part));
    if (appCookies.length) headers.cookie = appCookies.join('; ');
    else delete headers.cookie;
  }
  Object.assign(headers, identity);

  const send = upstream.protocol === 'https:' ? httpsRequest : httpRequest;
  const outgoing = send(upstream, {
    method: request.method, path: url.pathname + url.search, headers,
    signal: AbortSignal.timeout(30_000),
  }, incoming => {
    const forwarded = endToEnd(incoming.headers);
    if (forwarded['set-cookie']) {
      forwarded['set-cookie'] = forwarded['set-cookie']
        .filter(line => !gatewayCookie(line));
    }
    if (forwarded.location) {
      const location = URL.parse(forwarded.location, upstream.origin + url.pathname + url.search);
      if (location?.origin === upstream.origin) {
        forwarded.location = url.origin + location.pathname + location.search + location.hash;
      }
    }
    for (const name of SHARED_CACHE_HEADERS) delete forwarded[name];
    forwarded['cache-control'] = 'private, no-store';
    response.writeHead(incoming.statusCode, forwarded);
    pipeline(incoming, response, () => {});
  });
  outgoing.on('error', () => {
    if (response.destroyed) return;
    if (!response.headersSent) reply(response, 502, 'The private app is unavailable.');
    else response.destroy();
  });
  request.on('error', () => outgoing.destroy());
  response.on('close', () => {
    if (!response.writableFinished) outgoing.destroy();
  });
  request.pipe(outgoing);
}

function identityHeaders(claims) {
  if (typeof claims.sub !== 'string' || !claims.sub ||
      typeof claims.email !== 'string' || !claims.email || claims.email_verified !== true) {
    return null;
  }
  const headers = {
    'x-auth-subject': encodeURIComponent(claims.sub),
    'x-auth-email': encodeURIComponent(claims.email).replace(/%40/g, '@'),
  };
  if (typeof claims.name === 'string' && claims.name) {
    headers['x-auth-name'] = encodeURIComponent(claims.name);
  }
  return headers;
}

export async function createAccessGateway({issuer, origin, target, clientId, clientSecret}) {
  const issuerUrl = configuredUrl(issuer, {issuer: true});
  const publicUrl = configuredUrl(origin);
  const upstream = configuredUrl(target, {privateUpstream: true});
  if (!clientId || !clientSecret || publicUrl.hostname === issuerUrl.hostname ||
      publicUrl.origin === upstream.origin) {
    throw new Error('invalid_gateway_configuration');
  }
  const issuerId = issuerUrl.href.replace(/\/$/, '');
  const configuration = await oidc.discovery(
    new URL(issuerId), clientId, undefined,
    oidc.ClientSecretBasic(clientSecret), {
      timeout: 5,
      execute: issuerUrl.protocol === 'http:' ? [oidc.allowInsecureRequests] : [],
    },
  );
  const metadata = configuration.serverMetadata();
  if (metadata.issuer !== issuerId) throw new Error('invalid_auth_metadata');
  for (const [key, path] of Object.entries({
    authorization_endpoint: 'authorize', token_endpoint: 'token',
    userinfo_endpoint: 'userinfo', jwks_uri: 'jwks',
  })) {
    if (metadata[key] !== `${issuerId}/oidc/${path}`) throw new Error('invalid_auth_metadata');
  }
  oidc.enableNonRepudiationChecks(configuration);

  const callback = publicUrl.origin + CALLBACK_PATH;
  const secure = publicUrl.protocol === 'https:';
  const prefix = secure ? '__Host-auth-gateway-' : 'auth-gateway-';
  // Browser cookies are shared across ports. Keep each app's sign-in independent.
  const namespace = createHash('sha256').update(JSON.stringify([publicUrl.origin, issuerId, clientId]))
    .digest('base64url').slice(0, 22);
  const flowCookie = `${prefix}${namespace}-flow`;
  const sessionCookie = `${prefix}${namespace}-session`;
  const flows = expiringStore(1024);
  const sessions = expiringStore(4096);
  const cookie = (name, value, age) => setCookie(name, value, age, secure);

  async function begin(response, returnTo) {
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const verifier = oidc.randomPKCECodeVerifier();
    const location = oidc.buildAuthorizationUrl(configuration, {
      redirect_uri: callback, scope: 'openid email profile', state, nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
    });
    if (!flows.add(state, {nonce, verifier, returnTo, expires: Date.now() + LOGIN_SECONDS * 1000})) {
      return reply(response, 503, 'Sign-in is busy. Try again.');
    }
    reply(response, 302, '', {
      location: location.href, 'set-cookie': cookie(flowCookie, state, LOGIN_SECONDS),
    });
  }

  async function complete(request, response, url) {
    const state = cookieValue(request.headers.cookie, flowCookie);
    const flow = flows.get(state);
    if (request.method !== 'GET' || !flow || url.searchParams.get('state') !== state) {
      return reply(response, 400, 'This sign-in attempt could not be verified.');
    }
    flows.delete(state);
    const clearFlow = cookie(flowCookie, '', 0);
    let tokens;
    try {
      tokens = await oidc.authorizationCodeGrant(configuration, url, {
        expectedState: state, expectedNonce: flow.nonce, pkceCodeVerifier: flow.verifier,
      });
    } catch (error) {
      const refused = error instanceof oidc.AuthorizationResponseError;
      return reply(response, refused ? 403 : 502,
        refused ? 'Auth did not grant access to this app.' : 'Auth sign-in could not be completed.',
        {'set-cookie': clearFlow});
    }
    const subject = tokens.claims()?.sub;
    const age = Math.min(tokens.expiresIn() ?? 0, SESSION_SECONDS);
    if (!subject || !Number.isFinite(age) || age <= 0) {
      return reply(response, 403, 'Auth did not grant access to this app.', {'set-cookie': clearFlow});
    }
    const id = random();
    if (!sessions.add(id, {subject, token: tokens.access_token, expires: Date.now() + age * 1000})) {
      return reply(response, 503, 'Sign-in is busy. Try again.', {'set-cookie': clearFlow});
    }
    sessions.delete(cookieValue(request.headers.cookie, sessionCookie));
    reply(response, 303, '', {
      location: flow.returnTo, 'set-cookie': [clearFlow, cookie(sessionCookie, id, age)],
    });
  }

  async function handle(request, response) {
    const url = URL.parse(request.url, publicUrl);
    if (!request.url?.startsWith('/') || url?.origin !== publicUrl.origin ||
        url.pathname.startsWith('//') || url.hash) {
      return reply(response, 400, 'Invalid request target.');
    }
    if (url.pathname === CALLBACK_PATH) return complete(request, response, url);
    if (!SAFE_METHODS.has(request.method) && request.headers.origin !== publicUrl.origin) {
      return reply(response, 403, 'Open the app before submitting changes.');
    }
    const id = cookieValue(request.headers.cookie, sessionCookie);
    const session = sessions.get(id);
    if (!session) {
      if (request.method === 'GET') return begin(response, url.href);
      return reply(response, 401, 'Open the app to sign in.');
    }

    let identity;
    try {
      // Auth rechecks the company app assignment and Auth session for every request.
      identity = identityHeaders(await oidc.fetchUserInfo(configuration, session.token, session.subject));
    } catch (error) {
      if (![401, 403].includes(error.response?.status)) {
        return reply(response, 503, 'Auth could not verify access to this app.');
      }
    }
    if (!identity || !sessions.get(id)) {
      sessions.delete(id);
      return reply(response, 403, 'Auth no longer grants access to this app.', {
        'set-cookie': cookie(sessionCookie, '', 0),
      });
    }
    if (response.destroyed) return;
    proxy(request, response, url, upstream, identity);
  }

  return createServer((request, response) => {
    handle(request, response).catch(() => {
      if (!response.headersSent) reply(response, 502, 'The gateway could not complete this request.');
      else response.destroy();
    });
  });
}
