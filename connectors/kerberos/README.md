# Company desktop sign-in

Auth can use a managed browser's existing Kerberos session as one sign-in factor. The private connector accepts HTTP Negotiate using MIT GSSAPI. Auth maps the verified principal to an existing, active member of one employer, then applies the app's assignment and assurance rules. A passkey-required app sends the employee to a passkey prompt before opening the app.

## Configure the connector

Use a dedicated HTTPS hostname reachable by managed browsers on the company network. The Auth issuer and connector must have different hostnames. Register `HTTP/<connector-hostname>@<REALM>` in the company realm and put that principal's key in a dedicated service keytab. Configure the managed browsers to allow integrated authentication for the connector hostname alone. Keep the MIT replay cache enabled and accessible to the connector account. Use one connector instance per service principal and keytab so all of its exchanges share the replay cache.

Build from the Auth checkout with Node.js, a C compiler, and MIT Kerberos development headers and libraries installed. On Debian, the development package is `libkrb5-dev`.

```sh
pnpm install --frozen-lockfile
cc -O2 -Wall -Wextra -o connectors/kerberos/accept connectors/kerberos/accept.c $(krb5-config --cflags --libs gssapi)
node connectors/kerberos/serve.mjs
```

Set the following in the connector's private process environment before starting it. Bind to the private network interface for direct browser access, or keep loopback when a private proxy forwards traffic to it.

| Variable | Value |
| --- | --- |
| `AUTH_DESKTOP_ISSUER` | The exact Auth issuer for the installation employer |
| `AUTH_DESKTOP_CONNECTOR_ORIGIN` | The connector's HTTPS origin |
| `AUTH_DESKTOP_REALM` | The Kerberos realm as returned in tickets |
| `AUTH_DESKTOP_KEY` | A dedicated, random 32-byte key encoded as unpadded base64url, shared only with this Auth issuer |
| `KRB5_KTNAME` | The service keytab path, readable by the connector account |
| `AUTH_DESKTOP_TLS_CERT`, `AUTH_DESKTOP_TLS_KEY` | Paths to the connector's TLS certificate and private key |
| `AUTH_DESKTOP_BIND`, `AUTH_DESKTOP_PORT` | Listener address and port, defaulting to loopback and the origin's port |

## Enable it in Auth

Set the optional Worker secret `AUTH_DESKTOP_SSO` to a JSON object with these fields. For local Auth use the private `.dev.vars` file. This installation-owned binding serves the installation employer. Each isolated employer would need its own connector configuration and credentials. Keep the configuration with your private backups. Auth archives exclude it.

| Field | Value |
| --- | --- |
| `organizationId` | `root` |
| `connectorOrigin` | The connector's exact origin |
| `realm` | The connector's exact realm |
| `key` | The same base64url key as `AUTH_DESKTOP_KEY` |
| `principals` | A JSON object mapping exact Kerberos names such as `ada@EXAMPLE.COM` to Auth person IDs from that employer |

Use the realm's case-sensitive, single-component user principals. Use the person ID from the employer's People inventory, and remove a mapping before reusing its Kerberos principal for a different person. Members first claim their Auth account and confirm their email using the ordinary email-link flow. Desktop sign-in uses that existing email proof, which expires after 30 days. A managed user can choose **Continue with company desktop sign-in** from `/signin`, including after an assigned app redirects them there. Apps requiring a passkey also need the user to have enrolled one.

The connector sends a short-lived encrypted result to the browser for the configured issuer. Auth redeems it once against a binding in the initiating browser. If the browser cannot negotiate, use the connector's return link to choose another sign-in method and continue to the same app. Auth records `kerberos` as a sign-in method. Apps that request fresh authentication use Auth's interactive sign-in. Administrative writes require a passkey session and fresh email confirmation.

## Test with a local realm

On Debian, install `krb5-kdc`, `krb5-admin-server`, `krb5-user`, `libkrb5-dev`, a C compiler, curl with SPNEGO, and Chromium or the Playwright Chromium build. Run from the Auth checkout.

```sh
pnpm run test:desktop-sso
```

The tests create a private MIT realm with temporary service and user keytabs, use its domain tickets through curl and Chromium, and shut the realm down afterward. The connector supports loopback HTTP with `AUTH_DESKTOP_LOCAL=true` for local testing. The Auth Worker also needs its normal local mode to allow a loopback HTTP connector.
