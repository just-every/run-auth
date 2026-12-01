Auth runs on your own computer with one command. This page takes you from nothing to a signed-in owner with a passkey.

These guides are also published at https://run-auth.com/docs, and the run page is at https://run-auth.com/run.

The pages on https://run-auth.com are built from this repository's `docs/` folder and `src/site/`, so a fix to these guides goes live with the next change merged to `main`.

## Get Auth and start it

```sh
curl -fsSL https://runeditrun.com/install.sh | sh -s -- dev just-every/run-auth
```

That one line installs and runs `rer`, the Run Edit Run command, clones Auth into `run-auth`, installs everything and starts it. Git is required. Already have Node 22 or later? `npx -y @runeditrun/rer dev just-every/run-auth` does the same. To set Auth up without starting it, use `npx -y @runeditrun/rer setup just-every/run-auth`. Auth runs on macOS, Linux and Windows with WSL2. For an existing checkout, see [local setup with the pinned runtimes](../README.md#start-locally-with-your-own-owner-email).

The first start installs everything, sets up a local database, makes you the owner and prints two lines:

- `RER_READY` is the address Auth answers on, `http://localhost:` and a port.
- `RER_OPEN` opens Auth in your browser, already signed in as you. It carries this checkout's private key, so open it only on this computer.

Auth listens on `localhost` rather than an IP address because browsers only allow passkeys on a named host. The address is your **issuer host**: apps you link remember it, so choose it before you link any.

## Finish setup

The first page you see is **Finish setup**. Check the name and email of the owner, tick **I confirm this owner account is ready to use.** and choose **Finish setup**. Auth opens My account.

## Register your passkey

A browser that opened through `RER_OPEN` can look around. Administrator actions require a passkey.

1. In the same browser that opened `RER_OPEN`, visit `/__dev/outbox` on Auth's local address. Follow **Request an Auth sign-in link in this browser** and request a link for the owner email. Auth delivers it to the local outbox.
2. Return to the outbox, open the newest message and follow its link in the same browser. Then choose **Register a passkey** on **Sign-in methods** and confirm with your fingerprint, face or device PIN.

From now on you sign in at `/signin` with **Continue with a passkey**. Next: [invite your team](/docs/people) and [link your first app](/docs/apps).

## Stop and start again

From the checkout, `pnpm exec rer dev --stop` stops Auth and `pnpm exec rer dev` starts it again. Your local state stays in `.wrangler/state`.
