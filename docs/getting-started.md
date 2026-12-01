Auth runs on your own computer with one command. This page takes you from nothing to a signed-in owner with a passkey.

These guides are also published at https://run-auth.com/docs, and the run page is at https://run-auth.com/run.

The pages on https://run-auth.com are built from this repository's `docs/` folder and `src/site/`, so a fix to these guides goes live with the next change merged to `main`.

## Get Auth and start it

```sh
curl -fsSL https://runeditrun.com/install.sh | sh -s -- dev just-every/run-auth
```

That one line installs and runs `rer`, the Run Edit Run command, clones Auth into `run-auth`, installs everything and starts it. Git is required; rer brings Node and pnpm. Already have Node 22 or later? `npx -y @runeditrun/rer dev just-every/run-auth` does the same. To set Auth up without starting it, use `npx -y @runeditrun/rer setup just-every/run-auth`. Auth runs on macOS, Linux or Windows with WSL2, with git; rer brings pnpm. To start it again later, run `cd run-auth && rer dev`.

If you are adapting an existing checkout, run the pinned commands from its root with Node 22.20.0 and pnpm 10.12.4:

```sh
pnpm install --frozen-lockfile
pnpm exec rer setup --owner-email you@example.com
pnpm exec rer dev
```

If pnpm is unavailable, use `npm exec --yes --package=pnpm@10.12.4 -- pnpm` in place of `pnpm`.

The first start installs everything, sets up a local database, makes you the owner and prints two lines:

- `RER_READY` is the address Auth answers on, `http://localhost:` and a port.
- `RER_OPEN` opens Auth in your browser, already signed in as you. It carries this checkout's private key, so open it only on this computer.

Auth listens on `localhost` rather than an IP address because browsers only allow passkeys on a named host. The address is your **issuer host**: apps you link remember it, so choose it before you link any.

## Finish setup

The first page you see is **Finish setup**. Check the name and email of the owner, tick **I confirm this owner account is ready to use.** and choose **Finish setup**. Auth opens My account.

## Register your passkey

A browser that opened through `RER_OPEN` can look around, but changing anything as an administrator needs a passkey.

1. Open **Sign-in methods** and choose **Confirm my email**. In another tab of the same browser profile, visit `/__dev/outbox` on the address shown by `RER_READY`. Open the newest sign-in message for your owner address and follow its confirmation link in that profile. The outbox is available in the browser that opened the private `RER_OPEN` URL and sends no external mail.
2. Back on **Sign-in methods**, choose **Register a passkey** and confirm with your fingerprint, face or device PIN.

From now on you sign in at `/signin` with **Continue with a passkey**. Next: [invite your team](/docs/people) and [link your first app](/docs/apps).

## Stop and start again

`pnpm exec rer dev --stop` stops Auth from the checkout. `pnpm exec rer dev` starts it again with the same people, passkeys and apps.
