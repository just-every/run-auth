# Upgrade an adapted Auth installation

Keep the Auth release tag, your business changes and the installation data
separately identifiable. Keep business-specific files together and put any
edits to seed-owned files in small, named commits. Directory field definitions,
values, group rules and role grants are installation data. A Git merge does
not re-create them.

## Rehearse on a copy

1. Read `CHANGELOG.md` from your current seed tag through the
   target release. Check the Node, pnpm and RER pins, migration files, and any
   new deployment inputs. Keep your exact adapted commit and take a
   [local backup](/docs/backup-and-restore) before changing the live checkout.
2. Fetch from the seed remote and merge the target tag in a disposable branch
   or worktree. This example uses an existing `upstream` remote for the seed
   and an assumed current seed version of `v0.1.3`.

   ```sh
   git fetch upstream tag v0.1.4
   git worktree add -b rehearsal/auth-0.1.4 ../auth-upgrade HEAD
   cd ../auth-upgrade
   git diff --name-status v0.1.3..v0.1.4
   git merge --no-ff --no-commit v0.1.4
   git status --short
   git diff --cached --name-status
   ```

3. Review every conflict. Start with the incoming release's toolchain,
   dependency and generated metadata, then put your deliberate business change
   back on top. For dependency conflicts, resolve the manifests before
   regenerating the lockfile with the incoming pinned pnpm. Keep applied SQL
   files byte-for-byte. Add a new migration for a data change. If an incoming
   release changes an applied migration or a custom migration collides with a
   seed migration, stop before starting the merged app and resolve the upgrade
   path against a copy of the current data.
4. Install the locked dependencies. Stage your resolved files, then run
   `node scripts/edition-authoring/cli.mjs lock` and stage the regenerated
   `sources.lock.json`. If only the generated lock conflicted, use the
   incoming file as the starting point and regenerate it from the resolved
   tree. Run `pnpm exec rer check --profile first-party`, `pnpm check:sources`,
   `pnpm check:deployment-spec` and `pnpm exec rer verify` using the incoming
   pins, then commit the reviewed merge locally. Restore the backup into an
   empty checkout of the **old adapted commit** first. Import checks the
   archive's schema and migration inventory. With that installation stopped,
   check out the reviewed merge in the same directory, install its pinned dependencies and
   run setup with the same owner and saved issuer to apply pending migrations.
   Keep the old and rehearsal servers offline in turn when they share an
   issuer and port.
5. Sign in with an existing owner passkey, find a record by its business field,
   confirm its rule membership, and use a separate browser profile to test a
   delegated account. Check that it can see its assigned people and that an
   out-of-scope person and an owner-only action are refused. Exercise each real
   linked app and take a new archive from the upgraded copy before switching
   traffic. Retain the pre-upgrade archive, source and private configuration so
   rollback can restore them together. Switching Git revisions alone cannot
   reverse database migrations.

For `v0.1.3` → `v0.1.4`, incoming changes include the root package version,
hosted mail settings and corresponding release metadata. Keep your verified
hosted sender in private deployment configuration. If you change the seed's
`package.json` version on your business branch, the next release can conflict
on the same line. Record your business release separately, for example with a
Git tag.
