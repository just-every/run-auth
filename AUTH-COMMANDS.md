# Auth commands

This edition guide describes Auth's behavior where the copied Base command documentation describes a generic seed. The copied Base source remains unchanged.

Auth's host owns its issuer and passkeys. Choose it before linking; changing it is a provider move requiring the apps' owners to approve re-linking. Fresh local setup defaults to `localhost`; an explicit host or saved issuer is retained. Existing IP issuers require an explicit move before browser passkeys can be enrolled. The saved port is reused, otherwise 8787. An explicitly busy port fails.

Privacy: Auth shares email and name with apps each person uses. Under RER Managed, RER can sign link approvals for the account's Auth install; it receives people's data only as an ordinary linked app (README.md, RER trust).

Follow [the checkout instructions](README.md#start-locally-with-your-own-owner-email) to install the pinned tools and dependencies. Run these commands from that checkout:

```sh
pnpm exec rer setup --owner-email you@example.com --non-interactive
pnpm exec rer dev --non-interactive
pnpm exec rer dev --stop
pnpm exec rer preview --non-interactive
pnpm exec rer preview --stop
pnpm exec rer check --profile first-party
pnpm exec rer verify
```

Setup validates `rer-setup.json`, generates private settings, builds the Worker, migrates D1, claims the owner and publishes the initial public signing key. The key must age through the advertised JWKS cache lifetime before authorization can use it. Repeated setup preserves the saved owner and secrets. Setup does not mail a CLI-bound sign-in link.

`rer setup --answers FILE` with a `company` object prepares the public sign-in page and opens **My account** after Auth sign-in once the installation has a claimed owner. The setup name comes from `APP_NAME` or `company.name`. The installer saves the initial public support address from `company.email` once per installation, records the write in **Activity**, and includes the saved address in installation archives. Setup without company details uses the owner confirmation form at `/setup`.

`dev` runs Vite with real D1 data and prints `RER_OPEN`, which carries the checkout key. Open it only on this computer. The browser becomes the real development owner and can finish `/setup`; passkey administration remains unavailable until the owner proves email and enrolls/signs in with a passkey. Use that browser to open `/__dev/outbox` on the same origin. The outbox's Auth link goes to `/signin` to request a fresh email link. Open the new message's link in the same browser. `preview` serves the production build and also supports ordinary Auth sign-in.

Use an init process that reaps exited children when running Auth in a Linux container, for example Docker's `--init` option. Without one, setup or `dev --stop` can report a cleanup error after the listener has stopped. If setup reported that it claimed the owner, rerun the same setup command with the same owner email. This checks the existing owner and preserves the configuration and data. After stopping dev, check that the old Auth address no longer answers `/health` before building, verifying or starting another server.

First passkey enrollment begins with an Auth email-link session. An account with an existing passkey must use that passkey to enroll another. Email proof expires after 30 days; a passkey sign-in attempt then requests a new bound-browser email proof. Optional upstream sign-in still requires Auth email proof before first passkey enrollment and does not grant passkey administration.

Private local settings are mode-0600 `.dev.vars`; D1 lives in `.wrangler/state`. `AUTH_ENCRYPTION_KEY` is the generated wrapping secret. `AUTH_UPSTREAM_PROVIDERS` is an optional private JSON array of Base IdentityProviderConfig objects, restricted to Google, Microsoft and Okta. Each includes its id, preset and clientId, with the provider's issuer/tenant and private client authentication material. Microsoft and Okta require explicit subjectEmails mappings. Only safe visible provider labels and sign-in paths reach HTML. No live upstream credentials are included.

```sh
pnpm recovery --local
```

Recovery invokes local wrangler D1, invalidates unused prior token digests and installs a new digest. The raw token is saved to `.rer/local/recovery-token` with mode 0600; the command prints only that path. An authenticated owner redeems it through `POST /api/auth/recovery/token` with a same-origin JSON body containing `token`. The normal delayed recovery controls are on My account. This seed script (`scripts/auth-recovery.mjs`, not a `rer` verb) accepts no arguments or `--local`; it does not inherit the generic verb flags or perform a remote operation.

`export` first writes a signed grant map, then exports Auth's data by policy: people, emails, passkey public keys, clients, grants, subjects and history. The archive retains published password policy versions. Group-only password opt-ins, verifiers, sessions, keys and the pairwise key stay local. `import` restores into an empty checkout and refuses app origins that checkout cannot serve and active dev personas. After a restore, an administrator enables web passwords for the intended groups again and eligible workers set new passwords from My account. See LINKING.md. `reset --yes` destructively removes the declared local installation state and private settings; export first to keep it.

Import holds restored staff accounts until they accept a new invitation. After recovering owner access, open **People** and choose **Re-invite** on the staff member's row. Auth keeps the person's identity, name and role and requires fresh sign-in proof to open it again.

`build`, `doctor`, `describe`, `check`, `deploy` and `release` remain on the shared dispatcher. The retired `rer outbox` command directs you to dev's gated browser flow. Deploying a hosted issuer, upstream account registration and public release are separate owner operations. Local tests do not establish hosted acceptance or OpenID certification.

`rer deploy --demo --dry-run` uses `deploy-demo.json` to build the native throwaway demo plan for `demo.run-auth.com` under `.rer/demo-host`, without provider requests or deployment credentials. It does not deploy a hosted issuer. For an owner-account production deployment, replace the placeholder `MAIL_FROM` in `deploy.json` with a verified sender and supply the required private settings. `OWNER_EMAIL` is a deployment secret, never a Wrangler plain variable or public packaging input.

Required providers: People and Sign-in methods let passkey-authenticated owners and administrators set, change or remove an exact-domain provider rule. This uses the private configured provider ID; enrollment permission remains separate. Rules immediately apply to existing sessions and pending sign-in actions. If the provider is missing, access stays closed until the owner changes or removes the rule. The owner is exempt. After matching upstream sign-in, use Confirm my email for Auth email proof and then register or authenticate a passkey in that browser.

Company desktop sign-in uses the optional private Kerberos connector and `AUTH_DESKTOP_SSO` Worker binding. The setup and local-realm test command are in [Company desktop sign-in](connectors/kerberos/README.md).
