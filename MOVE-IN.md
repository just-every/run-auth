# Moving people into Auth

This guide is for an owner whose people already sign in through Google Workspace, Microsoft Entra, Auth0, Okta, JumpCloud, OneLogin or SAP Cloud Identity Services. It says what Auth can bring across from that provider, what it cannot, and the order that keeps you safe while you try it.

## First: should you move at all?

Keep your current provider if it already handles the applications, devices and offboarding you need. Auth is for a small business running a few compatible RER apps that wants one sign-in it runs itself, with permissions kept inside each app. It is not a replacement for a workforce identity suite.

Auth connects company apps over SAML, OpenID Connect and SCIM (see [COMPANY-APPS.md](COMPANY-APPS.md)), but an export carries none of those connections, so you set each app up again after people are in.

Plan a replacement before switching providers if you rely on any of these capabilities. The directory export carries none of their settings:

- device management and conditional-access policies. Configure Auth's network zones, new-country checks, and Linux device trust on the applicable apps.
- your provider's own policies, password rules or multi-factor settings

If any of those matter, keep your provider. You can still use it to sign in to RER apps (see step 1 below).

## What an invitation import carries

Auth reads the user list your provider exports, stages it for your review, and lets you admit people as ordinary invitations. From each row it keeps only:

- email address
- display name
- disabled state at the provider, when the export states it
- the provider's id for that person (the "source id")
- one context label, such as a Google org unit or a department, shown for your review only

The [Okta group and app preview](#okta-group-and-app-preview) also records relationships for planning.

**Nothing else moves.** Not passwords or password hashes, not multi-factor factors or passkeys, not app roles or group permissions, not sessions, devices, or the SAML, OpenID Connect and SCIM apps you connected at the provider (set those up again on Apps, as described in [COMPANY-APPS.md](COMPANY-APPS.md)), and not policy. Every person admitted from a file must open an email link in their own browser before they can sign in, exactly like someone you invite by hand. A matching email address is never treated as proof that the person owns it. Group and department labels never become permissions.

## Export routes, per provider

The original routes and fields below were checked in October 2026. The Okta CSV mapping follows Okta's public report documentation. If Auth refuses your file, it says why in plain words.

| Provider | How to export | What Auth reads | Not in the export, or not read |
|---|---|---|---|
| **Google Workspace** | Admin console, Directory, Users, Download users, as CSV or JSON. A Google Sheets download is read by saving the sheet as CSV. [Google: download a list of users](https://knowledge.workspace.google.com/admin/users/advanced/download-a-list-of-users?hl=en) | CSV: email, first and last name, org unit. JSON: id, primary email, name, suspended or archived, org unit. | The CSV's status column is not documented, so a CSV gives no disabled state and no source id. Use the JSON download if you want suspended people marked. |
| **Microsoft Entra** | Entra admin center, Users, All users, Download users, CSV. [Microsoft: download a list of users](https://learn.microsoft.com/en-us/entra/identity/users/users-bulk-download) | object id, mail (or user principal name when mail is empty), display name, account enabled, department. | Group membership, licences and app assignments. |
| **Auth0** | Management API bulk user export job, CSV or JSON (newline-delimited). Include at least `user_id`, `email`, `name` and `blocked`. [Auth0: bulk user exports](https://auth0.com/docs/manage-users/user-migration/bulk-user-exports) | user id, email, name, blocked. | Password hashes and credentials, factors, organizations, connections, callbacks. |
| **Okta Workforce Identity** | Download the User Accounts CSV as described below. Auth also accepts a saved JSON response from the Users API list (`GET /api/v1/users`) or an [Okta migration bundle](#okta-group-and-app-preview). [Okta: Users API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User/) | User ID, primary email or email-shaped login, full name and disabled state. The API JSON also provides department. | Auth uses the login only when primary email is blank, reduces account status to a disabled indicator, and discards other columns, including status-change dates. Groups, factors and app assignments stay in Okta. |
| **JumpCloud** | Admin portal, Identity Management, Users, Export, All Data, as CSV or JSON (`jcuserlist_yyyymmdd`). [JumpCloud: users list](https://jumpcloud.com/support/admin-portal-users-list) | id, email, names, state or suspended, department. Auth uses the username field to recognize the format and the file name to identify the export date. | Username and other profile fields are discarded. JumpCloud's page lists no columns; Auth uses the documented API field names. Check your first real file stages correctly. Devices and policies never move. |
| **OneLogin** | Activity → Reports → New Report → User Details. Save the report and download it as CSV. | User Id, Email, Full name or First name and Last name, disabled state derived from Status and State, and Department for review. | Original Status and State text, separate name components and every column outside that list. |

The test fixtures that match these formats, and which columns could not be confirmed, are listed in [tests/fixtures/move-in/README.md](tests/fixtures/move-in/README.md).

### Import an Okta User Accounts CSV

In the Okta Admin Console, open **Reports → Reports → Entitlements and Access → User Accounts**. Apply an unfiltered report for the full directory and click **CSV Export**. [Okta: User Accounts report](https://help.okta.com/oie/en-us/Content/topics/reports/access/user-account-report.htm)

In the destination employer in Auth, sign in with your administrator passkey and confirm your email under **Sign-in methods**. Within ten minutes, open **People → Move people in**, choose the original CSV, enter the day you downloaded it and click **Stage file**. Accounts without a confirmed **Active** status start unselected. The review also flags invalid email addresses, IDs with conflicting addresses in the file, and IDs already admitted from Okta. Review the file and select the people you intend to invite.

## Okta group and app preview

Use authorized exports from one Okta tenant. Follow the pagination links and assemble the JSON lists into a single version 1 bundle. Include at least one user and all six arrays. Use an empty array for any group or app section where the source has no records.

| Bundle field | Okta API response |
|---|---|
| `users` | Users from `GET /api/v1/users` |
| `groups` | Groups from `GET /api/v1/groups` |
| `apps` | Applications from `GET /api/v1/apps` |
| `groupMembers` | For each group, wrap `GET /api/v1/groups/{groupId}/users` as `{"groupId":"…","users":[…]}` |
| `appUsers` | For each app, wrap `GET /api/v1/apps/{appId}/users` as `{"appId":"…","users":[…]}`. Keep the app user's `id` and `scope`. |
| `appGroups` | For each app, wrap `GET /api/v1/apps/{appId}/groups` as `{"appId":"…","groups":[…]}`. Keep each group's `id` and, when supplied, its integer `priority`. |

Set `"format": "okta-migration"` and `"version": 1` at the top level. A small synthetic file shows the shape and example findings. [Example bundle](tests/fixtures/move-in/okta-migration.json) · [Okta Groups API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Group/) · [Okta Applications API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Application/) · [Okta application users](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ApplicationUsers/) · [Okta application groups](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ApplicationGroups/)

On **People → Move people in**, confirm your email and stage the bundle. The review lists every supplied membership and assignment, even when its user, group or app ID is absent from the inventory. References use case-sensitive Okta IDs within this batch. Duplicate IDs and assignments, existing-person collisions and disabled users are flagged. Group-derived app user records remain visible with a prompt to review the group assignment.

The preview keeps the normalized user fields listed above, group IDs, names and types, app IDs, labels and sign-on modes, and each relationship's endpoint IDs. App user scope and app group priority appear alongside the mappings. The review counts fields it leaves out by section, including additional profile attributes, assignment profiles and roles, and SAML, OIDC or SWA settings. An omitted object such as `settings` counts as one field. Keep the original export for details, and remove credentials, tokens, private keys and other secrets before uploading.

Use the inventory to plan manual group setup and work with app owners on SAML and OIDC configuration or alternatives for unsupported app modes. Staging leaves all current membership, app and grant records as they were. The preview is excluded from installation exports. If Auth erases a person whose staged row is in the bundle, it clears that batch's assignment preview. Stage a current export to review assignments again.

Each file is limited to 1 MB, up to 2,000 people, 2,000 groups and apps combined, and 2,000 assignment records. If you split a bundle, include the referenced users, groups and apps in each part.

## Move an Okta workforce in from saved API responses

For a one-time Okta Workforce Identity cutover, the company's agent can call `POST /api/auth/move-in/okta` with a file. Authenticate through Auth's usual administrator passkey and confirm email in that browser within ten minutes. Use the same browser session and exact Auth `Origin` for preview and apply. In an isolated employer, prefix every route below with the employer path from your Auth page, `/org/{id}`. The unprefixed route imports into the root employer. A Base bootstrap cookie, a preparer key, and a Business agent token confer no import authority.

Use the raw JSON array from `GET /api/v1/users` for a people-only move. For a workforce file, put the API response arrays in one JSON object keyed by their endpoint paths. The keys associate returned rows with their groups or applications. Each array contains the original Okta records.

| Endpoint | Array contents |
|---|---|
| `/api/v1/users` | User records. Required. The unfiltered list omits deprovisioned users. Include them with a supported filter such as `lastUpdated gt "1970-01-01T00:00:00.000Z"`. |
| `/api/v1/groups` | Group records. |
| `/api/v1/groups/{groupId}/users` | User records for each group's membership, including an empty array for an empty group. |
| `/api/v1/apps` | Application records, including inactive applications. |
| `/api/v1/apps/{appId}/users` and `/api/v1/apps/{appId}/groups` | Application user and group assignment records. |

Follow each response's `Link` header through the last page and concatenate the arrays for that endpoint. Keep IDs and rows as received. The receipt covers the collections supplied. A missing collection gives Auth no evidence about its contents. Auth checks management links for a conflicting source origin. Each file can contain up to 1 MiB and 2,000 total records. Preview also refuses an itemized receipt over 1 MiB. Use an export without credentials, and keep it private. Auth never calls Okta or follows any URL from the file. [Users API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/user) · [Groups API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/group) · [Applications API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application) · [Application Users API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationusers) · [Application Groups API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationgroups) · [Pagination](https://developer.okta.com/docs/api/#pagination)

1. POST same-origin JSON with `{fileName, exportDate, organization, text}`. Use the file's base name, the UTC export date as `YYYY-MM-DD`, the tenant's canonical HTTPS origin as `organization`, and the file contents as `text`. The preview returns a digest, counts and a result for each source ID and row number. Preview changes nothing.
2. Review the reasons and mapping. Take a restore point before applying to an existing installation. [Backup and restore](docs/backup-and-restore.md)
3. Repeat the POST with the same fields and the preview's `digest`. A changed file, session or directory can make a preview stale. Take a new preview if Auth returns `okta_import_preview_stale`. The apply creates the people and groups and records the receipt in one transaction.
4. Read the receipt under **People → Move people in** or at `GET /api/auth/move-in?batch=<batchId>`. Every entity count satisfies `in = carried + reportedNotCarried`. Each skipped row has a reason and each carried row identifies its native record. Re-uploading the same bytes for the same source tenant in this employer returns the saved receipt. Save it with your export. Source retention, person erasure or an installation archive restore can remove the row detail. Subsequent replays then return HTTP 410 with the original batch ID and make no changes. A different file cannot overwrite a person or a group already imported. This workforce route is a one-time import, with no invitation or undo action. Use the restore point to roll back.

| Okta data | Auth result |
|---|---|
| `ACTIVE` | Active member immediately. No invitation, enrollment reminder, email proof, role grant or session is created by the import. An ordinary first sign-in still proves identity to Auth. |
| `SUSPENDED`, `DEPROVISIONED` | Suspended, or terminated when deprovisioning has a valid `statusChanged` timestamp. Other known Okta statuses are held inactive with a receipt reason. An account in transition is held inactive pending review. Unknown statuses are skipped. |
| Person ID, email and display name | Tenant-scoped source ID, normalized email and native name. Missing display names use the record's first and last names. Existing accounts and ambiguous duplicate mailboxes are skipped. A source binding longer than Auth’s 128-character feed limit is reported. Active workers who match an existing destination group rule need separate access review. A subject previously admitted from an Okta invitation file is reserved even if its email changed. An active `user_import` hook requires the existing reviewed invitation flow for user rows. |
| Job title, department, city and account creation | Directory-owned title, department and location, and account creation time. Unsupported fields or values are listed by name in the receipt. Auth sign-in history starts with activity on Auth. |
| `OKTA_GROUP` and eligible memberships | New static groups and memberships between carried active users and newly created groups. Okta's managed groups, missing or ambiguous references, and inactive memberships are reported. The receipt flags a group whose membership response was omitted. Group descriptions, rules, ownership and application permissions have no mapping in this file. |
| Apps, assignments, credentials, provider links and logos | App trust and assignments need explicit setup in Auth with the app owner. Okta credentials, sessions and factors stay issuer-bound. The receipt identifies app and assignment rows and fields such as provider links. Auth never opens provider URLs or imports logos. [Company Apps](COMPANY-APPS.md) |

## The invitation import workflow

1. **Link one RER app and keep your provider as the directory.** Auth can send sign-in to Google, Microsoft or Okta through its upstream presets (the private `AUTH_UPSTREAM_PROVIDERS` setting described in [AUTH-COMMANDS.md](AUTH-COMMANDS.md)). You can also require that provider for your company's email domain, so offboarding at the provider still ends access. For Auth0 and JumpCloud there is no upstream sign-in route in Auth today; Auth has no generic OpenID upstream either. With those providers, step 1 is simply running Auth beside them for one app.
2. **Rehearse suspension and recovery while the old provider still works.** Suspend a test person on the People page and check the app refuses them. Run the local recovery token (`pnpm recovery --local`) and the delayed passkey recovery on My account, so you know how to get back in before anyone depends on Auth.
3. **Import people.** On People, choose **Move people in**, stage the export, and review it. Each row is marked new, already a person, a duplicate inside the file, disabled at source, on an email domain Auth refuses, or your own address. Disabled and duplicate rows start unselected. Admit the rows you want; nobody is emailed until you choose **Send invitations**. If you change your mind, **Undo this batch** removes the people it admitted who have not signed in, hold no passkey or app grant, and have no later activity. Everyone else stays, and the undo lists them with the reason. After an undo, staging the same file again starts a new batch. A CSV with more than 200 columns is refused before its rows are read; export the provider's standard user list.
4. **Keep the old provider until the last app has moved.** People sign in to Auth for the first time from their own email link. Leave the old provider running until every app you care about uses Auth and your recovery rehearsal has worked.

## Import SAP Cloud Identity Services users

In the SAP administration console, go to **Users & Authorizations → Export Users** and download the CSV. Keep `active`, `userName` and `emails[0].value` selected. Include `displayName`, `name.formatted`, or `name.givenName` and `name.familyName` for names. Select `id` for SCIM IDs and the enterprise SCIM department field for review context. [SAP Export Users documentation](https://help.sap.com/docs/IDENTITY_AUTHENTICATION/6d6d63354d1242d185ab4830fc04feb1/40c29d2632b744af9bc7b7d353616d52.html)

Auth stages one address per person. It uses the populated address marked primary or, if none is marked, the first populated email slot by index. Select both the value and primary flag for each email slot you export. Auth stages one display name, the active flag, the optional SCIM ID, and department context. All other data stays in the CSV, including usernames, user types, alternate addresses and their labels, separate name components, validity dates, and custom profile attributes.

Rows with `active=FALSE` or an unrecognised active value start unselected. Check account validity dates in SAP before admitting people. If one SCIM ID has different addresses in the file, correct the export and stage it again. If the destination employer already admitted the SCIM ID, use the existing person in Auth.

In the destination employer in Auth, sign in with your administrator passkey and confirm your email in **Sign-in methods**. Within ten minutes, open **People → Move people in**, choose the CSV and its export date, and select **Stage file**. Review the rows and admit the people you want to invite.

## Auth0 apps: the former subject map

Apps that used Auth0 know each person by Auth0's `user_id`. After admitting an Auth0 file, the review offers a CSV of each old `user_id` and the Auth email it was admitted as. Give it to an app's owner so they can rebind accounts deliberately. A former subject is only data: Auth never accepts a token carrying it, and apps receive Auth's own per-app subject, never the old one. Only admitted people are in the map; people you did not admit, or whom an undo removed, are not.

## Import a OneLogin User Details CSV

In OneLogin, open **Activity → Reports → New Report** and select **User Details**. This report requires a OneLogin subscription with Single Sign-On. Include **User Id**, **Email**, **Status**, **State** and **Full name** (or **First name** and **Last name**). Add **Department** if you want it shown during review. Run the report for the people you're moving and download it as CSV. [OneLogin Reports](https://onelogin.service-now.com/kb_view_customer.do?sysparm_article=KB0010386)

In the destination employer in Auth, sign in with your administrator passkey, confirm your email in **Sign-in methods** and open **People → Move people in** within ten minutes. Choose the CSV, enter its download date and select **Stage file**. Review the rows before admitting them as invitations. Suspended, inactive, locked, unactivated, unapproved, rejected and unlicensed accounts start unselected. Missing, unfamiliar and password-related statuses also need an explicit selection. Correct any missing or invalid email addresses in OneLogin before downloading a revised report. Resolve conflicting addresses for the same OneLogin ID there, too. If that ID already has a person in Auth, the existing record stays in place.

Auth combines name components into one display name and keeps Department only in the review. It discards every other report column, including alternate addresses (Work Email and Personal Email), usernames, contact and directory attributes, timestamps, app and group memberships, roles and permissions, policies, linked accounts, and authentication details. The OneLogin ID remains in the batch for review and duplicate checks.

## Data you stage

Staged rows hold personal data from the export (names, addresses, provider ids) until the batch is admitted or undone, and they stay in Auth's database for the record. They are listed only on the move-in review. `rer export` leaves out staged rows, and the former subject map travels with the people it belongs to in the signed grant map ([LINKING.md](LINKING.md#export-and-import)).

## What this does not prove

The formats here were built from provider documentation and hand-written test files. No provider account was used. Before a live cutover, export one real file from your tenant, stage it, and check the review before admitting anyone.
