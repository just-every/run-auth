# Adapt Auth for an organization

Use the [local setup guide](../README.md#start-locally-with-your-own-owner-email) first. The [Saltmarsh Outdoor Co. example](../examples/saltmarsh-outdoor-co/README.md) applies these settings to a small warehouse roster.

## Brand sign-in and the app

Edit `src/branding.json` in your installation's checkout. It contains public presentation values.

| Key | Where it is used |
| --- | --- |
| `name` | Installed home, setup, sign-in, account pages, and email-link sign-in |
| `primaryColor` | Six-digit hex colour for the installed home, setup and primary actions in the Auth app |
| `tagline` | Optional line under the brand in sign-in and account pages |
| `signInMessage` | Optional instruction on `/signin`. The default names the issuer host |

Fresh setup reads the name and colour as defaults and keeps both copy fields. For an existing setup, previously saved installer answers take precedence when setup is run again. To replace them, pass `--answers` with an owner-only JSON file inside the checkout containing `APP_NAME` and `PRIMARY_COLOR`. Keep public branding in the checkout and keep secrets in the documented private settings. Restart dev after changing branding. Build the Worker again before previewing a production build.

## Add fields to People

Sign in as an owner or administrator using a passkey. In **Sign-in methods**, choose **Confirm my email** and complete the link in the same browser. Save administrator changes within ten minutes of confirmation.

- On **People**, choose **Define directory field**. Enter a stable lowercase key and a label, and select text, number, yes/no, date or choice. For a choice, enter one value per line. Type and choices are fixed once the key is used.
- **Onboard worker** and **Edit** show custom fields. People rows display their effective values, and the search box matches those values.
- **Export all people CSV** downloads the current organization's entire directory as seen by an owner or administrator with a passkey. The CSV includes effective directory values and stable field keys such as `x.warehouse_shift`. Empty values produce blank cells. Use `/api/auth/directory.csv?f.x.warehouse_shift=closing` for a filtered download.

For scripts using an administrator's authenticated browser session, define a field with `POST /api/auth/directory/attributes` and JSON such as `{"name":"warehouse_shift","label":"Warehouse shift","type":"choice","choices":["day","closing"],"visibility":"admin"}`. The response returns the key `x.warehouse_shift`. Send `set: {"x.warehouse_shift":"closing"}` when posting to `/api/auth/directory/onboard` or `/api/auth/directory/edit`. See `GET /api/auth/directory?f.x.warehouse_shift=closing` for exact, case-insensitive filtering. Ordinary `q` matches name and email in the API. CSV uses the same filters and includes all matching rows.

## Make a group follow a rule

Create the group under **Apps → Groups**. Then open **People → Groups and rules**, choose the group and field, and preview the rule before setting it. Auth evaluates rules when you onboard or edit a worker and shows why each person belongs to the group. If an administrator removes a matching person, that exclusion persists until membership is added back. App assignments to a group follow its membership.

See [People](people.md) for source precedence, bulk edits and worker states.
