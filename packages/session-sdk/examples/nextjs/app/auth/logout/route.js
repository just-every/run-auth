import { NextResponse } from 'next/server';
import { configuration, endSession, sessionCookies, settings, takeTransaction } from '../../../lib/auth.mjs';
import { buildEndSessionUrl } from 'openid-client';

export async function POST(request) {
  const setup = settings();
  if (request.headers.get('origin') !== setup.app.origin) {
    return new Response('Sign-out requests must come from this app.', { status: 403 });
  }

  const { session, transaction, options } = sessionCookies(setup.app);
  takeTransaction(request.cookies.get(transaction)?.value);
  const ended = endSession(request.cookies.get(session)?.value);
  const signedOut = new URL('/?status=signed-out', setup.app);
  let target = signedOut;
  if (ended) {
    try {
      const config = await configuration(setup);
      // Auth asks the employee to confirm. The app sends no ID token in the URL.
      target = buildEndSessionUrl(config, {
        client_id: setup.clientId,
        post_logout_redirect_uri: signedOut.href,
      });
    } catch {
      target = new URL('/?status=local-signout', setup.app);
    }
  }
  const response = NextResponse.redirect(target, 303);
  response.cookies.set(session, '', { ...options, maxAge: 0 });
  response.cookies.set(transaction, '', { ...options, maxAge: 0 });
  return response;
}
