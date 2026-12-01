import { NextResponse } from 'next/server';
import * as oidc from 'openid-client';
import {
  beginSession, configuration, sessionCookies, settings, takeTransaction,
} from '../../../lib/auth.mjs';

export async function GET(request) {
  const setup = settings();
  const { transaction, session, options } = sessionCookies(setup.app);
  const pending = takeTransaction(request.cookies.get(transaction)?.value);
  const callback = setup.callback;
  callback.search = request.nextUrl.search;
  const query = callback.searchParams;
  const finish = path => {
    const response = NextResponse.redirect(new URL(path, setup.app), 303);
    response.cookies.set(transaction, '', { ...options, maxAge: 0 });
    return response;
  };

  if (!pending || query.getAll('state').length !== 1 || query.get('state') !== pending.state) {
    return finish('/?status=state');
  }
  if (query.getAll('iss').length !== 1 || query.get('iss') !== setup.issuer.origin ||
      ['code', 'error'].some(name => query.getAll(name).length > 1) ||
      query.has('code') === query.has('error')) {
    return finish('/?status=failed');
  }
  if (query.get('error') === 'access_denied') return finish('/?status=denied');
  if (query.has('error')) return finish('/?status=failed');

  try {
    const config = await configuration(setup);
    const tokens = await oidc.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: pending.verifier,
      expectedState: pending.state,
      expectedNonce: pending.nonce,
    });
    const claims = tokens.claims();
    if (!claims?.sub || !Number.isInteger(claims.exp) || tokens.token_type !== 'bearer') {
      return finish('/?status=failed');
    }
    const seconds = Math.min(300, tokens.expiresIn() ?? 0, claims.exp - Math.floor(Date.now() / 1000));
    if (seconds <= 0) return finish('/?status=failed');

    const id = beginSession(request.cookies.get(session)?.value, {
      subject: claims.sub,
      accessToken: tokens.access_token,
    }, seconds);
    const response = finish('/protected');
    response.cookies.set(session, id, { ...options, maxAge: seconds });
    return response;
  } catch {
    return finish('/?status=failed');
  }
}
