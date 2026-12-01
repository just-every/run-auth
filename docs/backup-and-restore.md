# Back up and restore a local Auth installation

Keep three things together by recovery date. Store them privately and record the
checkout's exact Git commit and issuer URL with the backup.

| Keep | Contents |
| --- | --- |
| Adapted source | The matching Git commit, dependency lockfile, migrations, branding and business changes |
| RER archive | Portable root directory data, including attribute definitions and values, groups and rules, scoped role definitions and grants, public passkey records, linked-app identities and the signed grant map |
| Private configuration and a reconfiguration record | Local `.dev.vars` held in protected custody, plus the settings and external integrations you need to re-establish. Keep credentials in their own protected storage. |

The archive is sensitive. It contains names, emails, directory attributes and
history. It excludes live sessions, in-flight email confirmations, signing and
pairwise keys, recovery factors other than the public passkey records, staged
move-in rows, connector and machine credentials, and installation-local
settings such as notification and factor policies. The archive manifest lists
the excluded stores. Keep a record of provider, connector, policy and trust
settings the archive omits. Recreate them through their ordinary setup flows. Issue fresh
credentials for integrations that need them.

For a readable roster, use the signed-in administrator's
`GET /api/auth/directory?limit=200&offset=0` and advance the offset until the
reported total is covered. Custom attributes are under `fields` with their
values and sources. **Roles → Export scoped people** gives a JSON attachment
within the holder's export permission and edit scope. It also applies the
account rank fence and requires fresh email confirmation. The roster and the
scoped download serve different purposes from the installation archive.

## Export

Stop the checkout's dev or preview server before exporting. Run the commands
from the adapted checkout with its installed dependencies. Once installed,
`pnpm exec rer` uses the checkout's pinned RER.

```sh
pnpm exec rer dev --stop
# If you started preview instead, use pnpm exec rer preview --stop.
pnpm exec rer export --output exports/auth-before-upgrade.rer
```

Use a new filename for each export. Keep the archive outside any served
directory, and secure the separate private configuration before **reset** or
replacing the machine. The installation archive lives in `exports/` by default.

## Restore

1. Make a fresh checkout of the exact adapted commit that produced the archive.
   Install its pinned dependencies with `pnpm install --frozen-lockfile`.
   Leave the database empty. Both `setup` and a first `dev` can claim an
   owner, which makes this checkout ineligible for import.
2. Restore the original local issuer and private settings through your
   protected configuration store before starting Auth. Use mode 0600 for
   `.dev.vars`. Retain the original owner address, `AUTH_ORIGIN`, and local
   mail configuration. Prevent ordinary traffic from reaching the rehearsal
   copy. Stop the source installation before reusing its address.
3. Import, then start on the original host and port. For a source at
   `http://localhost:8787`, stage the archive inside the destination checkout
   with restricted permissions and use a relative path from that checkout:

   ```sh
   mkdir -p exports
   install -m 600 /absolute/private/path/auth-before-upgrade.rer exports/auth-before-upgrade.rer
   pnpm exec rer import --input exports/auth-before-upgrade.rer --yes
   pnpm exec rer dev --host localhost --port 8787
   ```

   For a local rehearsal with no external integrations and no saved private
   settings, run `pnpm exec rer setup --owner-email ORIGINAL_OWNER --host localhost --port 8787`
   **after import** and before dev. This can regenerate local settings while
   retaining the imported owner and issuer address.

4. Sign in from a clean browser profile with the owner's existing passkey.
   Check a directory field and rule membership, then check a delegated member
   in a separate browser profile. Confirm excluded settings and connections
   were re-established. Exercise linked apps before letting traffic in, and
   take a second export as proof the restored copy can back itself up.

For the RER-linked OIDC flow, the signed map preserves app-facing subject
bindings at the original issuer. Linked apps re-link with their unchanged keys
and fetch the new signing keys. Test the actual relying party. Separately
configured SAML, provisioners and other integrations can require new trust or
credentials. See [Linking](/docs/linking) for the exact RER link behavior.

If import reports a populated destination, use another empty checkout. For a
schema refusal, start with the source commit and unchanged migration files.
See [upgrade an adapted copy](/docs/upgrading-an-adapted-copy) to bring the
restored data forward after import. Keep the original archive in either case.

If a later archive records an erasure, restore from that archive. To check an
earlier archive against that record, stage both archives in the destination
and pass the later one with `--journal exports/auth-after-erasure.rer`.
Auth refuses an archive taken before the erasure checkpoint.

## Locked out

For the local owner, `pnpm recovery --local` saves a one-use emergency token
to a private file and prints its path. Redeem it in the owner browser as
[Auth commands](/docs/commands) describes, then register a replacement
passkey. Issue it after import. An old recovery token cannot be restored.

## Transfer boundaries

A new issuer host is a provider move. People must register passkeys there and
each app's owner must approve the new link.

This procedure covers the local root installation. Installation export and
import refuse active isolated employers. A root archive may retain anonymous
evidence from an erased employer. Credentials and sealed unfinished remote
work stay excluded. An employer-owner archive and inactive restore are tracked
in AUTH-TRANSFER-002. Hosted issuer disaster recovery is tracked in AUTH-OPS-001.
