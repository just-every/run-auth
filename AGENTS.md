# Auth: agent instructions

Auth is a Run Edit Run seed at just-every/run-auth with the run site run-auth.com.
Run commands from the seed root. Use the exact `@runeditrun/rer` version in
`package.json` for package-mode seeds. For example, run
`npx -y --cache .rer-home/npm @runeditrun/rer@PIN dev` with the recorded pin.

## Launch for review

Run `rer dev` for a local look. It sets up a fresh checkout on its own.
Share the ready address and keep `RER_OPEN`, a sign-in credential, private to
the owner. Stop with `rer dev --stop` before building or verifying.

## Set up for a company

Run `rer install`, then `rer setup --answers PATH --non-interactive` with
a private mode-0600 JSON file keyed by `rer-setup.json`. Use the company's
approved details and owner mailbox. Keep answers, credentials and sign-in
links out of Git and logs. Use `rer dev` to check setup and sign-in locally.
Follow [bring-it-up](https://github.com/runeditrun/agent-harness/blob/main/skills/bring-it-up/SKILL.md)
for handover and owner approvals.

## Change, deploy and prove

Read `CONTRACT.md` and the seed notes below. Change the UI, rules, schema or
infrastructure to meet the company’s requirements. Run typecheck, the affected
journeys and `rer build`. Use the owner-approved account and settings for
`rer deploy`. After an authorized deployment, run `rer smoke` against that
environment and check the declared job and its cleanup. Use synthetic records
and local mail sinks during development. The owner handles provider sign-in
and payments.

## Take an update

Follow [take-update](https://github.com/runeditrun/agent-harness/blob/main/skills/take-update/SKILL.md)
to merge the release tag and rehearse schema changes on restored data.
For a rer pin move, run `node /path/to/base/foundation/pin-move.mjs --to VERSION`
from the seed root. Review the reported migrations and run the door tests.
Regenerate the edition source lock after the last source or documentation change.

## Agent door and data

Keep the shared [agent door](https://github.com/runeditrun/base/blob/main/modules/agent-door/ADOPTING.md)
and its declared conformance journey current with the rer pin. Enforce live
authority, scoped grants and consent at the server. Require native human
approval when the door declares it. Preserve audit and erasure guarantees.

Keep applied migrations byte-for-byte and put schema changes in new numbered
files. Back up before destructive work and rehearse restore in an empty
destination. Use the product’s signed-in move-in flow to review and reconcile
incoming records. Keep exports private and follow
[backup-and-restore](https://github.com/runeditrun/agent-harness/blob/main/skills/backup-and-restore/SKILL.md).
List new Markdown in `docs/site.json` as a page or GitHub-only file.

<!-- The sections above are Base's, regenerated from Base's foundation/template/AGENTS.md. Everything below is this seed's own and is kept as it is. -->

## Work on Auth

Set the issuer host before linking apps. A host move needs app-owner approval
to re-link. Keep secrets server-only and private HTTP authorization in each handler.

Use `OWNER_EMAIL` from the company's records and set `company.name` or `APP_NAME`.
The optional `company.email` is published as sign-in support. See
[Auth commands](AUTH-COMMANDS.md) for local setup, mail and the development outbox.

Base's bootstrap and dev sessions confer no production Auth privileges. First
enrollment requires Auth email proof. Additional enrollment and administration
require passkey proof. Recheck fresh local email confirmation inside enrollment,
recovery and administration writes. Keep the dev bridge in `src/server.dev.ts`
out of production and protect the private listener and local files.

Read [the shared agent door guide](docs/shared-agent-door.md) for Auth's
`agent-surface.json` subset. Business rosters bind existing admitted native IDs.
Apply native role checks, signed company policy and human approval to agent work.
Use [Agents](docs/delegated-agents.md) for separate, human-approved preparation.

Keep Auth's signed grant map and exact issuer, origin and callback binding.
Review [backup and restore](docs/backup-and-restore.md) and
[erasure](docs/erasure.md) before moving or deleting installation data. Preserve
the root erasure custody fence around shared agent evidence and Business bindings.

Use `pnpm exec rer` with the pinned Node and pnpm versions. Check
[acceptance](ACCEPTANCE.md) for the affected clauses. Regenerate `docs/agents.md`
with `node scripts/agent-docs.mjs write` after registry changes. Run
`node scripts/edition-authoring/cli.mjs lock` after the last edit.

Lander-Regenerate: node ./scripts/contract-docs.mjs write
