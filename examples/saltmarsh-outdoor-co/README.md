# Saltmarsh Outdoor Co.

Saltmarsh is a fictional online outdoor-gear retailer with a fulfillment warehouse in Thomaston, Maine. Its staff use Auth to sign in to the shop and warehouse tools. The warehouse lead needs a closing crew roster that follows shift changes, including seasonal hires.

## Brand the installation

From the repository root after [installing the pinned runtimes and dependencies](../../README.md#start-locally-with-your-own-owner-email), copy the example branding into a fresh working checkout, then set up the local owner.

```sh
cp examples/saltmarsh-outdoor-co/branding.json src/branding.json
pnpm exec rer setup --owner-email owner@saltmarsh.example --non-interactive
pnpm exec rer dev
```

For an already configured checkout, use the same copy command while dev is stopped, then restart dev. A later setup can reuse previously saved name and colour unless you override them with setup answers. See [adapting Auth](../../docs/adapting-auth.md).

Open `/signin` in a fresh local browser to see the Saltmarsh name, forest green button and crew sign-in copy. Complete [owner enrollment](../../README.md#start-locally-with-your-own-owner-email) and confirm the owner's email in **Sign-in methods** before saving directory changes.

## Set up the warehouse roster

1. On **People**, choose **Define directory field**. Set **Label** to `Warehouse shift`, **Key** to `warehouse_shift`, **Type** to **Choice**, and enter `day`, `closing`, and `weekend` on separate lines. Keep **Visibility** at **Administrators** and save.
2. On **Apps**, under **Groups**, create `Warehouse closing crew`. On **People → Groups and rules**, choose that group and set **Where** to **Warehouse shift**, **Condition** to **is**, and **Value** to `closing`. Preview and set the rule. New members now enter that roster automatically when assigned the closing shift.
3. On **People → Onboard worker**, add `Piper Reed` at `piper@saltmarsh.example`, location `Thomaston, ME`, and shift `closing`. Add a second worker with the `day` shift. Both shifts appear on their rows. Search for `closing` to find Piper and check that the rule lists Piper as a member.
4. Choose **Export all people CSV**. The file has an `x.warehouse_shift` column with the effective shift for each worker. To export only the closing crew, open `/api/auth/directory.csv?f.x.warehouse_shift=closing` in the same administrator browser.
5. Edit Piper's shift to `weekend` and save. Piper leaves the closing group and the closing-only export. The person ID and the invitation stay with the same worker.

This example uses the directory field and group rule extensions. The group is a roster on its own. Assign it to an app only if that app should follow the same rule.
