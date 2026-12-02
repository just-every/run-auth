Back up a local Auth installation with an archive, the company source it ran and the private settings held separately.

## Export

Use the checkout's pinned Node, pnpm and installed dependencies. Commit any company source changes used by the installation, including changes to `src/branding.json`. If you ran preview, stop it first with `pnpm exec rer preview --stop`. From the Auth checkout, choose a new absolute `BACKUP_ARCHIVE` path in its private `exports/` directory or in private storage outside the checkout. Stop dev and export:

```sh
(
  set -eu
  changes=$(git status --porcelain)
  if [ -n "$changes" ]; then
    printf '%s\n' 'Save the running company source in a clean Git checkout before exporting.' >&2
    exit 1
  fi
  pnpm exec rer dev --stop
  pnpm exec rer export --output "$BACKUP_ARCHIVE"
  git rev-parse HEAD
)
```

Record the printed source commit, issuer address and owner email alongside the backup. Keep the company commit reachable in a retained repository. Keep any private configuration required for this installation, such as upstream provider settings, under its existing custody.

The archive holds people and their emails, passkey public keys, linked apps, the identifiers each app knows people by, and history, with a signed map of which app may sign in whom. It leaves out sessions, private keys and secrets, so keep it private but know that it cannot sign anyone in by itself. The `exports/` folder is never published or served.

SCIM offboarding plans and their verified results travel with the installation archive. Reconnect the SCIM apps after restoring so Auth can resume unresolved removals.

## Restore

For a full recovery, restore into a fresh, empty checkout at the recorded backup commit. If the old installation still has later work, keep it stopped, export its damaged state to a new archive and rehearse in scratch. Repair only the affected records where possible. For a restore that needs to respect later erasures, stage the later archive privately as well, pass its staged path with `--journal` and include that file in the cleanup trap. Verify later changes and access revocations before switching traffic. Record any metadata created by the repair, such as new membership timestamps or audit entries.

Set `BACKUP_SOURCE` to the company repository or retained checkout, `BACKUP_COMMIT` to the recorded commit and `BACKUP_ARCHIVE` to the absolute archive path. Use the Node and pnpm versions pinned by that commit. Set `OWNER_EMAIL`, `AUTH_HOST` and `AUTH_PORT` from the recorded owner and issuer. Keep the original runtime stopped when reusing its address. From a directory with no `auth-restored` checkout, run:

```sh
(
  set -eu
  git clone "$BACKUP_SOURCE" auth-restored
  cd auth-restored
  git switch --detach "$BACKUP_COMMIT"
  pnpm install --frozen-lockfile
  install -d -m 700 .rer/recovery
  (
    trap 'rm -f .rer/recovery/auth.rer' EXIT
    install -m 600 "$BACKUP_ARCHIVE" .rer/recovery/auth.rer
    pnpm exec rer import --input .rer/recovery/auth.rer --yes
  )
  pnpm exec rer setup --non-interactive --owner-email "$OWNER_EMAIL" --host "$AUTH_HOST" --port "$AUTH_PORT"
  pnpm exec rer dev
)
```

Import verifies the archive and refuses app addresses the new copy cannot serve. The staged file is removed when the import finishes, including on failure. Keep the original archive private. If a step fails, resolve the error before retrying. Use an empty checkout for another import.

Setup prepares the new checkout's private settings and signing keys. Reapply any required private provider configuration from its secure custody before returning the installation to use. Verify that the owner and a member can sign in with their existing passkeys and that the restored records open at their original links. Follow [Export and import in the linking guide](https://github.com/just-every/run-auth/blob/main/LINKING.md#export-and-import) to re-link apps with their existing keys and verify their sign-ins. Take a fresh export from the restored installation before switching traffic.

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
