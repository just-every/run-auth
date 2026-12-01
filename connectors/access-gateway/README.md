# Auth access gateway

Run this gateway beside a private HTTP app that accepts identity headers. Each process fronts one app and uses one company's Auth issuer and OIDC registration. Employees can launch the app from **Your apps** in Auth or open the gateway URL directly.

## Register the app in Auth

1. On **Apps**, choose **Add an OpenID Connect app**. Select `client_secret_basic`, check **Require PKCE**, and leave the subject set to **Pairwise**.
2. Set **Redirect URIs** to the gateway origin followed by `/_auth/callback`. Set **App sign-in URL** to the gateway origin or the page employees should open. Leave **Extra claims** blank.
3. Save the client ID and the one-time client secret in the gateway's server-side configuration. Assign the employees or groups who can launch the app.

## Start the gateway

Install the seed's locked dependencies from the repository root using `pnpm install --frozen-lockfile`. These settings use a local Auth issuer at `http://localhost:8787` and a private app at `http://127.0.0.1:4175`.

```sh
export AUTH_GATEWAY_ISSUER=http://localhost:8787
export AUTH_GATEWAY_ORIGIN=http://127.0.0.1:4174
export AUTH_GATEWAY_TARGET=http://127.0.0.1:4175
export AUTH_GATEWAY_PORT=4174
export AUTH_GATEWAY_CLIENT_ID='<registered client ID>'
node connectors/access-gateway/serve.mjs
```

Supply `AUTH_GATEWAY_CLIENT_SECRET` through a service manager or a private environment file before starting the process. Open `http://127.0.0.1:4174` or use the launcher. For an employer organization, use its full issuer URL, including `/org/<id>`, and create the OIDC registration in that organization. Give Auth and each private app a distinct hostname. Browsers share application cookies across ports on the same hostname. HTTP is accepted for loopback Auth and gateway addresses. For remote access, terminate HTTPS at a trusted proxy on the gateway host, forward the configured gateway origin to this loopback listener, and disable caching for the gateway route.

For a fresh Auth installation, allow five minutes for its published signing keys to become active before trying sign-in.

Configure the app to trust the following gateway headers and restrict direct network access to the app to the gateway. Treat `X-Auth-Subject` as the app's stable account key.

| Header | Value from Auth UserInfo |
| --- | --- |
| `X-Auth-Subject` | App-specific OIDC subject |
| `X-Auth-Email` | Verified email |
| `X-Auth-Name` | Display name, when present |

Values use URI percent encoding for spaces, non-ASCII characters and other characters that need escaping. Decode once as UTF-8 if needed. The gateway removes browser-supplied `X-Auth-*` headers and common forwarding identity headers, then sets the three headers above. Gateway cookies and browser Authorization headers stay out of the upstream request.

The gateway checks UserInfo before every forwarded request. When Auth refuses an existing session, the gateway blocks the request, including after an assignment is removed or the Auth session ends. If Auth is unreachable, the gateway returns an unavailable response. The gateway keeps token state in memory for up to five minutes. The next navigation starts a fresh OIDC flow, which reuses the employee's Auth session if it is still valid. Browser requests that modify data must originate at the gateway origin.

This connector covers one header-based HTTP app. Kerberos, path-level policy, outbound tunnels and container or VM packaging remain part of the broader gateway contract.
