import { NextResponse } from 'next/server';
import * as oidc from 'openid-client';
import {
  beginTransaction, configuration, sessionCookies, settings, transactionSeconds,
} from '../../../lib/auth.mjs';

export async function GET(request) {
  const setup = settings();
  try {
    const config = await configuration(setup);
    const verifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const target = oidc.buildAuthorizationUrl(config, {
      redirect_uri: setup.callback.href,
      scope: 'openid email profile',
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    const { transaction, options } = sessionCookies(setup.app);
    const id = beginTransaction(request.cookies.get(transaction)?.value, { verifier, state, nonce });
    const response = NextResponse.redirect(target, 303);
    response.cookies.set(transaction, id, { ...options, maxAge: transactionSeconds });
    return response;
  } catch {
    return NextResponse.redirect(new URL('/?status=unavailable', setup.app), 303);
  }
}
