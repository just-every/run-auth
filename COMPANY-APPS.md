# Company apps: SAML, OpenID Connect, password sign-in and SCIM

Administrators connect the company's SaaS and internal apps on **Apps** (`/app/apps`). Every write there needs a passkey administrator with a fresh email confirmation, like all Auth administration; publishing a new SAML signing certificate is the owner's. Access is decided by **assignment**: a person, or a group they belong to, assigned to the app, while the person is active. Unassigned people get no assertion, code or token, and removing an assignment ends access at the next sign-in. Apps added for RER linking (LINKING.md) are separate and keep their strict profile.

## Network zones

In **Apps**, open an app's **Network zone** and enter an IPv4 or IPv6 CIDR range or individual address on each line. **Preview network zone** compares the published and draft decisions for an optional sample address or your verified browser address. **Publish network zone** applies that preview to the app. An empty list restores unrestricted sign-in.

A restricted app needs a client address verified at Cloudflare Worker ingress. Auth denies requests with missing or invalid address evidence, including requests from the local listener and Cloudflare Worker subrequests. A sample address is for preview only. Auth checks the address when a person opens the app from the launcher, completes SAML sign-in or authorizes an OpenID Connect app. **Activity** shows the matched allowlist entry or the default deny rule, plus the reason and policy revision.

Publishing a changed zone cancels outstanding OIDC authorization codes for that app. Its server still exchanges a fresh code from its own network. Offline OIDC consent rechecks the browser address, and refresh grants for restricted apps require a verified address in the zone. Publishing applies to new authorization and token issuance. Sessions already established at the app follow the app's own session policy.

## SAML 2.0 identity provider

| | |
| --- | --- |
| Entity ID and metadata | `https://<issuer host>/saml/metadata` |
| Single sign-on | `/saml/sso` (HTTP-Redirect and HTTP-POST) |
| Single logout | `/saml/slo` (HTTP-Redirect and HTTP-POST) |
| IdP-initiated launch | `/saml/launch/<app id>`, only for apps that allow it |
| Sign out of Auth and every SAML app | `/saml/logout` |

Add an app from its service-provider metadata (pasted) or from its entity ID and assertion consumer URL. Per app: NameID format (`persistent`, `emailAddress`, `unspecified`, `transient`; persistent is a stable identifier for that app alone), what is signed (response, assertion or both) with RSA-SHA256 or RSA-SHA512, optional assertion encryption (AES-256-GCM or AES-128-CBC, RSA-OAEP key transport) to the app's encryption certificate, attributes mapped from email, name, first and last name, person ID, app role or groups, and whether people may open it from Auth. RSA-SHA1 is accepted only as a named exception on an app.

Auth checks each request: the issuer is a configured app, the signature (required when the app signs requests, always for logout messages), the destination, a five-minute clock window, that the request ID was not used before, and that the consumer address is one the app registered. A failure before the consumer address is trusted shows a page in Auth and sends nothing to the app. Single logout ends the Auth session first, then visits every other app the session signed in to, then answers the app that asked.

Certificates roll over with overlap: **Publish a new certificate** adds it to the metadata without signing; once apps trust it, **Start signing with it**; the previous certificate stays published until **Stop publishing**.

## OpenID Connect apps (general profile)

Register an app with its redirect URIs and client authentication: `client_secret_basic`, `client_secret_post`, `private_key_jwt` (its public JWKS) or `none` for a public native or browser app, which must use PKCE (S256); any app can be made to require PKCE. Redirect URIs match exactly; a native app may use a private-use scheme (`com.example.app:/callback`). A client secret has 256 random bits, is shown once and stored only as a digest; **Make a new secret** keeps the previous one working for the overlap you choose (up to seven days).

- **Consent:** an administrator's assignment is the employer's consent; people are not asked again. Scopes: `openid` with `email`, `profile` (name and the app's mapped claims) and `groups`.
- **Session:** a code lasts 60 seconds and is redeemed once. ID tokens and access tokens last at most five minutes and never outlive the Auth session; no refresh tokens are issued. Subjects are pairwise per app unless the app is set to the public subject (the person ID).
- **UserInfo** (`/oidc/userinfo`) answers only while the session, the person and the assignment all hold.
- **Logout:** RP-initiated logout at `/oidc/logout` (with `id_token_hint` and a registered `post_logout_redirect_uri`) ends the Auth session, loads each signed-in app's front-channel logout URI with `iss` and `sid`, and posts a signed `logout+jwt` to each back-channel logout URI, retried for up to 24 hours.
- **Keys:** ID tokens are RS256 by default (ES256 per app), signed with keys published in `/oidc/jwks` before use and retained until issued tokens expire.
- The implicit and hybrid flows are available only to an app registered with them allowed, for legacy software that needs them.

### New-country passkey check

Under **Sign-in methods**, an administrator can save a **New-country passkey check** for the company’s OpenID Connect apps. Confirm your email in the same browser first. The rule starts off. Once enabled, it looks at the employee’s last 20 successful app authorizations under the rule, counting each session once per country and keeping its most recent use. An unfamiliar country requires a fresh passkey for that app request. If there is no history yet, the first sign-in from a reported country requires a passkey.

Auth uses the country Cloudflare attaches to the browser request. For a request with no country, choose **Require a fresh passkey**, **Allow**, or **Deny**. This setting also applies on local installations without country metadata. Find the signal, country, source, and result in **Activity** by filtering for `oidc_country_decision`.

Installation archives carry the Activity records. A restored installation starts with the rule off and an empty country history. Save the rule again to resume checks.
### Linux device trust

An administrator can open **Linux device trust** on a company OIDC app and select **Required**. The default maximum check-in age is five minutes. Set this for each app that needs the policy. Employees still need an assignment.

1. In the browser you use for company apps, open **Sign-in methods** and confirm your work email and passkey. Download the Linux connector and select **Start Linux enrollment**.
2. On that Linux device, run the displayed command with Node.js 22 or later. Paste the connector response into Auth, name the device and select **Pair Linux device**.
3. Run the `watch` command shown under the paired device and keep it running while using protected apps. It checks in every 30 seconds by default. For a shorter app window, add a shorter interval in seconds at the end of the command. Keep the Linux device's clock synchronized.

Pair again after starting a new Auth session, including after sign-out or session expiration. After pairing succeeds, replace the old `watch` command with the new one shown under the device. Employees can remove their own device in **Sign-in methods**. Administrators can revoke devices for lower-ranked accounts there. Activity records pairing, removal, revocation, policy changes and refused launches. A revoked connector key cannot pair again. If a device needs replacing after revocation, contact the administrator before enrolling with a new connector key.

The connector stores a per-issuer software key in a private file under `$XDG_STATE_HOME/run-auth-device` or `~/.local/state/run-auth-device`. It proves possession of that key through signed check-ins. Hardware-backed identity and device posture are outside this policy. Auth blocks new authorization, code redemption and UserInfo when trust is unavailable. Requiring device trust ends the app's offline grants. The relying party controls its own existing sessions. A `rer export` archive keeps the app's policy and check-in window. Device pairings are installation-local and employees pair again after import.

## SCIM 2.0 provisioning

Connect an app's SCIM base URL and bearer token (sealed in Auth, never shown again; replace it with **Replace token**). Auth then creates, updates (name, email, app role), deactivates or deletes, and reactivates accounts as assignments, group membership and people change, and pushes assigned groups if asked. Each change is sent when it happens and read back; the app's page shows every obligation with its event, sent and verified times, and flags anything unverified after 15 minutes. Auth adopts only accounts carrying its own external ID: an existing account with the same user name is held until an administrator binds it. Rate limits (429 with Retry-After) and outages are retried; **Reconcile now** (and a daily run) reads every page of remote users and repairs drift. **Preview changes** lists what a sync would do, marking deactivations and deletions.

## Password-only apps in Chrome

1. In **Apps**, select **Add a password-only app**. Enter its exact HTTPS sign-in URL and the CSS selectors of the username and password fields, such as `#login` and `#password`. Both fields must be in one top-level form that posts back to the same origin. Local Auth also accepts HTTP loopback sign-in URLs.
2. Assign the app to a person or group. Each assigned employee opens **My account → Your apps**, selects **Save app sign-in**, and enters their individual app username and password. Auth encrypts both fields at rest and excludes them from exports. Employees re-enter their credentials after an import.
3. In Chrome, open `chrome://extensions`, turn on **Developer mode**, and use **Load unpacked** to select `extensions/chrome` from the Auth checkout. From **My account**, select **Auth sign-in** in the Chrome toolbar, enter the account page address if it isn't already filled in, and choose **Connect Auth site**. Approve access to that site.
4. Keep **My account** open. Select **Open** on the app tile, then select **Fill and sign in** in the Chrome extension on the app's tab. The same action works when you visit the exact sign-in URL directly. Auth checks the person's current session and assignment at each request. Removing access blocks the next fill. Use the app's own session controls to end an already signed-in session.

## Catalog

Google Workspace, Microsoft 365, Slack, GitHub Enterprise Cloud, AWS IAM Identity Center, Salesforce and Zoom recipes fill an app's SAML settings and, where the vendor offers SCIM, its connector. Each recipe states the edition and permissions it needs, how to test with one person, how to roll certificates and what sessions survive. None is marked verified until it has been run against an authorized test tenant.

## Lifecycle events

**Event subscriptions** send each lifecycle event to an HTTPS endpoint as it happens: people invited, activated, suspended, restored or given a new role; group membership; app assignments and removals; provisioning verified or failed; recovery requested, approved, cancelled or completed; and domain policy. Each event has a stable ID (`evt_…`), a version, an ordering number (`seq`), a subject and data, and never carries a secret, link or token. Deliveries follow the Standard Webhooks scheme: `webhook-id`, `webhook-timestamp` and `webhook-signature` (`v1,` and a base64 HMAC-SHA256 over `id.timestamp.body` with the `whsec_` secret). A 2xx answer means received, nothing more; 429 (with Retry-After), timeouts and 5xx are retried with backoff for three days, other 4xx answers stop that delivery. **Make a new secret** signs with both secrets for 24 hours. A subscriber that missed events reads `GET /api/auth/events?after=<seq>&limit=<n>` with `Authorization: Bearer <read key>`; the read key opens nothing else. Endpoints must be public HTTPS host names: IP addresses and private or internal names are refused.
