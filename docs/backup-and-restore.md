Everything Auth knows lives in the folder you cloned: people, passkeys (their public halves), apps and history. Back it up by exporting it, and restore by importing into a fresh copy.

## Export

Stop Auth, then export:

```sh
rer dev --stop
rer export --output exports/auth.rer
```

The archive holds people and their emails, passkey public keys, linked apps, the identifiers each app knows people by, and history, with a signed map of which app may sign in whom. It leaves out sessions, private keys and secrets, so keep it private but know that it cannot sign anyone in by itself. The `exports/` folder is never published or served.

SCIM offboarding plans and their verified results travel with the installation archive. Reconnect the SCIM apps after restoring so Auth can resume unresolved removals.

## Restore

Import into a fresh, empty copy of Auth, then start it on the same address (host and port) the old copy used:

```sh
npx -y @runeditrun/rer install just-every/run-auth --dir auth-restored
cd auth-restored
rer import --input ../run-auth/exports/auth.rer --yes
rer dev
```

Import checks the archive and restores it in one step, and refuses app addresses the new copy cannot serve. On the same address every linked app carries on with its existing link, and the retained owner can sign in with their passkey. The new copy makes new signing keys, which apps pick up by themselves.

Other staff start suspended. As the owner, sign in with a passkey and confirm your email in **Sign-in methods**. In **People**, check each address and role before choosing **Re-invite**. The person must confirm a new email link before their existing account opens. They keep their profile, preferences and history, and register new passkeys. To cancel a pending invitation, choose **Suspend**.

An old manager approval cannot grant access after restore. The requester can cancel the pending request and submit a new one after both people return.

## Start over

`rer reset --yes` deletes this copy's local data and private settings. Export first if you want to keep anything; reset leaves the `exports/` folder alone.

## Locked out

If the only administrator loses their passkey, a recovery token gets you back in on your own computer:

```sh
pnpm recovery --local
```

It saves a one-use token to `.rer/local/recovery-token` (readable only by you) and prints just that path. Signed in as the owner, redeem it as [Auth commands](/docs/commands) describes, then register a new passkey. A token only works on the computer where Auth runs; it never works over the network.

## Moving to another host

Changing the issuer host is a provider move, not a restore: passkeys are bound to the old host, so people register new ones and each app's owner approves the new link. Choose the host before you link apps, and keep it.

## Isolated employer boundary

Every employer currently created by Auth is isolated. Installation roles cannot export or restore its directory. `rer export` and `rer import` therefore refuse while an active isolated employer exists, and import refuses an archive containing one. A separate employer-owner-authorized archive and inactive restore door remains AUTH-TRANSFER-002 work. Anonymous evidence from an already erased employer can be included in an installation archive; sealed unfinished remote work and credentials remain excluded. This boundary does not grant permission to erase an employer for a backup.
