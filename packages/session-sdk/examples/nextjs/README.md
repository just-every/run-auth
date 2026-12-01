# Auth Next.js quickstart (0.1.0)

This App Router example signs employees into a Next.js app using one Auth
installation. The employee page checks the live Auth session and app assignment
through UserInfo on every request.

## Run against local Auth

1. From the Auth checkout, run `rer install`, `rer setup --owner-email you@example.com`
   and `rer dev`. Use the localhost app origin from `RER_READY`. Sign in at
   `/signin` and request your email link. Run `rer outbox` from the Auth checkout
   and open the sign-in message in the same browser. Finish setup and register
   a passkey under **Sign-in methods**.
2. In Auth, open **Apps → Add an OpenID Connect app**. Enter these settings:

   | Setting | Value |
   | --- | --- |
   | App name | Next.js quickstart |
   | Redirect URIs | `http://localhost:3000/auth/callback` |
   | App sign-in URL | `http://localhost:3000/auth/signin` |
   | Client authentication | `client_secret_basic` |
   | Require PKCE | Checked |
   | After sign-out redirect URIs | `http://localhost:3000/?status=signed-out` |

   Keep the client ID and the client secret shown when you save. Invite an
   employee under **People**. In the new app’s **Give access to** menu, assign
   that person or a group they belong to. If Auth asks for fresh email
   confirmation, use **Confirm my email** under **Sign-in methods**. Use a
   separate browser profile for the employee.
3. In this example directory, create a private `.env.local` file with permissions
   limited to your account and these values:

   ```dotenv
   APP_ORIGIN=http://localhost:3000
   AUTH_ISSUER=http://localhost:8787
   AUTH_CLIENT_ID=<client ID shown by Auth>
   AUTH_CLIENT_SECRET=<client secret shown by Auth>
   ```

   Replace the issuer with the actual Auth origin, leaving off the trailing slash.
   Use the same host spelling and port in the browser and registration.
   If port 3000 is busy, update the three app URLs and `APP_ORIGIN` together,
   then pass `--port YOUR_PORT` after `npm run dev --`.
4. With Node 22.20.0 or later, run `npm ci` and `npm run dev`. Open
   `http://localhost:3000/protected` in the employee browser profile. Choose
   **Sign in with Auth** and complete the employee’s email or passkey sign-in.
   With a fresh install, allow five minutes from setup for the signing keys to
   become usable. If you request an email link, use `rer outbox` from the Auth
   checkout and confirm the sign-in message in the employee profile.
5. The employee page shows the signed-in employee’s email. Select **Sign out**
   to end the app session immediately, then **Sign out** again on Auth to end
   that browser’s Auth session. Open `/protected` again to see the sign-in prompt.

## Profile and troubleshooting

The example uses the general OpenID Connect web profile with server-side
`client_secret_basic`, authorization code, S256 PKCE, state, nonce and
`openid email profile`. `openid-client` validates the token response and ID
token signature using the configured issuer’s published keys. It caches keys
in process and fetches updated keys as needed. Auth publishes replacements
before signing with them, with a five-minute publication window. If you rotate
the app secret, update the private environment and restart Next.js before
the previous secret expires.

If Auth refuses the redirect before returning to the app, compare the
registered URI to `APP_ORIGIN` followed by `/auth/callback`, including the exact
scheme, host, port and path. If the app refuses the callback, start from
**Sign in with Auth** again in the same browser and tab. The browser must still
hold the transaction cookie, and Auth must return its matching state and
issuer. A second start replaces the earlier transaction. If Auth refuses
access, check the employee’s active assignment.

The app uses opaque HTTP-only cookies and keeps the transaction verifier and
access token in memory on the server. Sessions last at most five minutes.
When Auth rejects the access token, the app discards the session. If an
administrator restores a revoked assignment, the employee signs in again.
After expiry, a new authorization request can use an existing Auth sign-in.
This profile uses no offline access or refresh tokens. A process restart
clears the local store.

For a single-process HTTPS installation, set both origins to their public
HTTPS addresses, register the matching app URLs in the same company’s Auth
installation and supply the secret through private server configuration. Run
`npm ci`, `npm run build` and `npm start` behind the HTTPS listener. A scaled
deployment needs a shared transaction and session store with atomic transaction
consumption and session deletion. Use a dedicated host for the app in production.
