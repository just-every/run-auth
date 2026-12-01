# Auth

Auth is an owner-run identity provider for email-link and passkey sign-in. It includes a directory of people, sign-in methods, activity, recovery and a private-key-authenticated OpenID Connect authorization-code service. It is MIT licensed, declares `oidc-provider@1`, and never depends on that interface itself.

The host owns the issuer and passkeys: choose it before linking apps. Changing that host is a provider move requiring the apps' owners to approve re-linking. It does not silently preserve an issuer or passkey origin.

Privacy: Auth shares each person's email and name with the apps they use. Under RER Managed, RER can sign link approvals for the account's Auth install: Auth then links the account's newly admitted apps without anyone typing, marks each one RER-made and tells its administrators. RER never receives people's data from Auth except as an ordinary linked app, for the people who sign in to RER through it.

RER trust: an Auth install RER provisioned carries RER's per-account public key in its `RER_LINK_APPROVAL_KEYS` setting and its first owner is claimed through RER's signed owner claim (`/auth/owner-claim`). An owner who runs Auth themselves can adopt it into Managed by adding RER's key on **Sign-in methods** (passkey plus a fresh email proof in this browser). Withdraw it there at any time: the key ends for good, later approvals signed with it are refused, and links already made stay until you remove them on **Apps**. Leaving Managed withdraws it too. An install that trusts no RER key never contacts RER.

## Run Auth

Sign in with a touch: passkeys and email links for your team, and one sign-in across the apps you link. Visit [run-auth.com](https://run-auth.com) for Auth and [run-auth.com/run](https://run-auth.com/run) for the two steps; the guides are at [run-auth.com/docs](https://run-auth.com/docs) and in [docs/](docs/).

```sh
npx -y @runeditrun/rer dev just-every/run-auth
```

That one line clones Auth, installs dependencies and starts an owner trial. It needs Node 22 or later; without Node, `curl -fsSL https://runeditrun.com/install.sh | sh -s -- dev just-every/run-auth` brings its own. To set it up without starting it, use `npx -y @runeditrun/rer setup just-every/run-auth --non-interactive --owner-email you@example.com`. To start it again later, run `cd run-auth && pnpm exec rer dev`. Runs on macOS, Linux or Windows with WSL2 and Git.

## Start locally with your own owner email

The source lives at [just-every/run-auth](https://github.com/just-every/run-auth). Use Node 22.20.0 and pnpm 10.12.4. With a fresh checkout, run:

```sh
git clone https://github.com/just-every/run-auth.git
cd run-auth
npx -y @runeditrun/rer install
pnpm exec rer setup --owner-email you@example.com --non-interactive
pnpm exec rer dev --non-interactive
```

If you already cloned the repository, start at the install command. `pnpm exec rer` uses the checkout's pinned CLI and works without a global `rer` command. Use `--non-interactive` in a headless shell to run setup with the supplied email and open the dev URL manually.

In a Linux container, use an init process that reaps exited children, such as Docker's `--init`. If setup claims the owner and then reports a cleanup error, see [Auth commands](AUTH-COMMANDS.md).

If the CLI cannot download pnpm but npm can reach your configured registry, install both pinned tools in a user-owned directory and retry from the checkout:

```sh
npm install --prefix "$HOME/.local/share/auth-toolchain" --no-save node@22.20.0 pnpm@10.12.4
export PATH="$HOME/.local/share/auth-toolchain/node_modules/.bin:$PATH"
npx -y @runeditrun/rer install
```

Fresh setup chooses `localhost`, which supports browser passkeys. Explicit hosts and saved issuers are preserved. An existing IP issuer needs an explicit host move before passkey enrollment; setup never rewrites it silently.

`rer setup` claims the first owner through Base, applies D1 migrations, publishes the initial signing key and stops its temporary runtime. Open the credential-bearing `RER_OPEN` URL from `rer dev` only on this computer. It establishes a genuine, key-gated Auth development session as that owner. A dev session has no administrator rights without passkey proof.

To exercise first enrollment, open the private `RER_OPEN` URL and wait for Auth to open. Go to `/__dev/outbox` on the same localhost address. Follow **Request an Auth sign-in link in this browser** at the top of the outbox and enter your owner email. Return to the outbox in that same browser. Choose **Read message** on the newest sign-in message, then **Open this link**. Confirm your email, finish `/setup`, then register a passkey in **Sign-in methods**. Subsequent administrator sign-in requires a passkey. The local outbox sends no external mail.

## Adapt Auth to your business

Change the installation brand in [`src/branding.json`](src/branding.json) before setup. `name` is the display name, `primaryColor` is a six-digit hex colour, `tagline` is the short line under the brand and `signInDescription` is the instruction on the sign-in form. Leave the description empty to keep the instruction that names the issuer host. Restart dev after changing branding, and rebuild it into production output. The brand applies to the installation's own sign-in and directory. Isolated employers use the standard Auth brand. Branding is separate from the issuer host and passkey relying-party ID. If you commit an adaptation in your own checkout, stage any new files before running `node scripts/edition-authoring/cli.mjs lock` and `pnpm check:sources`.

In **People**, [define a directory attribute and use it in a group rule](docs/people.md#custom-directory-attributes). The [Kettle & Crumb example](examples/kettle-and-crumb/) walks through branding, adding and exporting a field, and automatically maintaining a wholesale roster.

## Implemented and pending

The independent slice includes browser-bound email proof, WebAuthn, recovery, people invitations/domain admission/suspension, account and activity pages, encrypted ES256 signing keys, and authorization code with PKCE, state, nonce and `private_key_jwt`. Google, Microsoft and Okta can be configured through the private optional `AUTH_UPSTREAM_PROVIDERS` JSON setting; no live upstream account is configured here. In People or Sign-in methods, a passkey-authenticated owner or administrator can require one configured provider for an exact email domain. This is separate from allowing new accounts at a domain. The owner is exempt; everyone else must prove that provider before email, passkey or recovery can continue.

Auth is an `oidc-provider@1` link provider: the Apps page approves and removes apps, and link tokens let `rer setup --non-interactive` link one app. Agents can propose links too. Auth keeps the interface versions apps report. Sign out everywhere, suspension fences and RP-initiated logout reach linked apps. `rer export` carries a signed grant map, and `rer import` restores it into a fresh install. [LINKING.md](LINKING.md) describes all of it. No OpenID certification or hosted deployment acceptance is claimed.

**SSH access** lets engineers in assigned Auth groups use passkeys and their own Ed25519 keys to obtain ten-minute OpenSSH certificates. See the [Linux SSH setup guide](docs/ssh-access.md) to configure trust on your servers.

## Moving people in

People, **Move people in** stages a user list exported from Google Workspace, Microsoft Entra, Auth0, Okta, JumpCloud or OneLogin, shows what needs a decision, admits chosen rows as ordinary invitations and can undo the batch. Nothing but email, name, disabled state and the provider's id moves: no passwords, factors, roles, groups, sessions or apps. `rer export` leaves out staged rows that were never admitted. Read [MOVE-IN.md](MOVE-IN.md) before using it, including who should keep their current provider.

See [Auth commands](AUTH-COMMANDS.md) for browser sign-in, recovery, private settings and the exceptions to the copied [Base command contract](SEED-COMMAND-CONTRACT.md). [Acceptance](ACCEPTANCE.md) names the real checks and remaining dependencies.

Hosted mail and deployment inputs are documented in [Host Auth](HOSTING.md).
