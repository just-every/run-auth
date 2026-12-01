# Brightpath Physio

Brightpath Physio runs four Leeds clinics in Headingley, Chapel Allerton,
Horsforth and the city centre, with 30 practitioners across the group. Auth
manages staff access to clinic tools. Keep patient records in the practice
system.

This example uses one root Auth installation and four clinic groups within
it. Each worker has one primary clinic, even if they occasionally cover a
shift elsewhere. Use the reserved `brightpath.example` addresses below only in
a local rehearsal.

## Put on the Brightpath brand

From an Auth checkout containing this example, create a business branch or
worktree before applying it:

```sh
git apply --check examples/brightpath-physio/sign-in.patch
git apply examples/brightpath-physio/sign-in.patch
cp examples/brightpath-physio/branding.json src/branding.json
```

Use `owner@brightpath.example` as the local setup owner and follow the
[checkout setup and browser passkey steps](../../docs/getting-started.md).
The existing
`src/branding.json` sets the setup name and colour. The example patch
edits seed-owned presentation files for colours and wording on the actual
sign-in screen, the email link and confirmation page, and the signed-in
header. Stage those edits, regenerate `sources.lock.json` with
`node scripts/edition-authoring/cli.mjs lock` after installing dependencies,
and commit the applied edits with the regenerated lock. Verify the teal
button and “Use your work email or passkey to open your clinic tools.” on
`/signin` in a signed-out browser, then check the local sign-in email and
confirmation screen.

## Onboard by primary clinic

In the owner's passkey session, use **Sign-in methods → Confirm my email**
and confirm in that browser. Within ten minutes, run the following
same-origin request from the browser console on Auth. Keep this tab in the
owner's browser profile.

```js
await fetch('/api/auth/directory/attributes', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    name: 'base_clinic',
    label: 'Primary clinic',
    type: 'choice',
    choices: ['headingley', 'chapel allerton', 'horsforth', 'city centre'],
    visibility: 'admin',
    employeeEditable: false
  })
}).then(async response => {
  if (!response.ok) throw new Error(await response.text())
  return response.json()
})
```

The response returns the field key `x.base_clinic`. On **People → Onboard
worker**, add Priya Shah (`priya@brightpath.example`, Headingley) and Ellis
Ward (`ellis@brightpath.example`, Horsforth) as employees. Pick their
**Primary clinic** on the onboarding form. `headingley` in the People
search should leave Priya's row. For a readable list or an
installation archive, follow [backup and restore](../../docs/backup-and-restore.md).
The directory endpoint accepts the exact filter
`/api/auth/directory?f.x.base_clinic=headingley`, and the matching export
value is stored as `fields["x.base_clinic"].value`. The Roles JSON
download instead stores effective values directly under `fields`.

Use rule-based clinic membership in place of manual rostering. On
**Apps → Groups**, enter **Headingley clinic** and choose **Create group**.
On **People → Groups and rules**, choose that
group and **Primary clinic → is → headingley**. Preview, check that Priya
is included and Ellis is absent, then choose **Set rule**. Repeat for the
other clinic values when their rosters are ready. A future change to a
practitioner's primary clinic updates the rule-based membership.

## Give a clinic lead their own login

Onboard Rowan Bell (`rowan@brightpath.example`) as a member. Rowan uses a
separate browser profile and completes ordinary email-link and passkey
setup. Use the [scoped-role walkthrough](../../docs/administrator-roles.md)
to grant Rowan **Manager** with **Headingley clinic** in the view scope
and an empty edit scope. Keep Rowan's own profile unassigned to a clinic for
this minimal fixture.

Rowan should be able to open **Roles → People in your scope** and see Priya.
Ellis, the full People and Apps screens, scoped export and recovery actions
should be unavailable to Rowan. The owner can check all three staff records.
Use the [upgrade guide](../../docs/upgrading-an-adapted-copy.md) and the
[backup walkthrough](../../docs/backup-and-restore.md) to repeat these checks
after restoring or upgrading the installation.

The example's branding patch, configuration and source lock merged cleanly
from `v0.1.3` to `v0.1.4`. The source lock passed after regeneration.
A separate rehearsal that changed the downstream
`package.json` version conflicted with the incoming version line. Keeping
the seed's package metadata and recording the business release separately
removed that overlap.

The local restore rehearsal imported an archive into an empty checkout at
the same issuer. The owner and clinic lead signed in with their existing
passkeys, and the directory filter, group rule and scoped roster still
worked. Old browser sessions required a new sign-in.
