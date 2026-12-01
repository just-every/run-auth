Auth runs on your own computer with one command. This page takes you from nothing to a signed-in owner with a passkey.

These guides are also published at https://run-auth.com/docs, and the run page is at https://run-auth.com/run.

The pages on https://run-auth.com are built from this repository's `docs/` folder and `src/site/`, so a fix to these guides goes live with the next change merged to `main`.

## Get Auth and start it

```sh
curl -fsSL https://runeditrun.com/install.sh | sh -s -- dev just-every/run-auth
```

That command installs Run Edit Run, clones Auth into `run-auth`, installs dependencies and starts an owner trial. Git is required. With Node 22 or later, you can also run `npx -y @runeditrun/rer dev just-every/run-auth`. To set up Auth with your own email without starting dev, run `npx -y @runeditrun/rer setup just-every/run-auth --non-interactive --owner-email you@example.com`. Auth runs on macOS, Linux and Windows with WSL2.

The first start installs everything, sets up a local database, makes you the owner and prints two lines:

- `RER_READY` is the address Auth answers on, `http://localhost:` and a port.
- `RER_OPEN` opens Auth in your browser, already signed in as you. It carries this checkout's private key, so open it only on this computer.

Auth listens on `localhost` rather than an IP address because browsers only allow passkeys on a named host. The address is your **issuer host**: apps you link remember it, so choose it before you link any.

## Finish setup and register a passkey

1. Open `RER_OPEN` in a browser on the same computer and wait for Auth to open. Go to `/__dev/outbox` on the same localhost address and choose **Request an Auth sign-in link in this browser**. Enter the owner's email address. Auth delivers the message to the local outbox.
2. Return to the outbox in the same browser. Choose **Read message** on the newest sign-in message and select **Open this link**, then **Continue to Auth**.
3. On **Finish setup**, check the owner name and email. Tick **I confirm this owner account is ready to use.** and choose **Finish setup**.
4. Open **Sign-in methods**, choose **Register a passkey** and confirm with your fingerprint, face or device PIN.

From now on you sign in at `/signin` with **Continue with a passkey**. Next, [invite your team](/docs/people) and [link your first app](/docs/apps).

## Stop and start again

From the checkout, `pnpm exec rer dev --stop` stops Auth. `pnpm exec rer dev` starts it again with everything as you left it: people, passkeys and apps live in this folder.
