# Kettle & Crumb

Kettle & Crumb bakes in Mount Eden and supplies bread and pastries to 40 Auckland cafés. Its dispatch and café account teams need a shared roster for wholesale. Bakery and shop staff still sign in through the same Auth installation.

## Install the example locally

Use a fresh Auth checkout and follow the [local install guide](../../README.md#start-locally-with-your-own-owner-email) through dependency installation. Run these commands from the checkout root:

```sh
cp examples/kettle-and-crumb/branding.json src/branding.json
pnpm exec rer setup --owner-email owner@kettleandcrumb.example --owner-name 'Bakery owner' --non-interactive
pnpm exec rer dev --non-interactive
```

Open the local outbox and complete the [owner enrollment steps](../../README.md#start-locally-with-your-own-owner-email) on localhost. The sign-in and email confirmation pages show Kettle & Crumb, the sign-in page addresses the bakery team, and the primary button uses the terracotta brand colour. The addresses in this example use the reserved `.example` domain. Use the local outbox for them.

## Route new staff onto the wholesale roster

1. In **Sign-in methods**, choose **Confirm my email** and complete the outbox link in the same browser. You have ten minutes after that confirmation to make directory changes. Confirm again if it expires.
2. In **People → Directory attributes → Define an attribute**, set **Field key** to `team_assignment`, **Field label** to **Team assignment**, **Field type** to **Choice** and **Who can see it** to **Administrators**. Enter `bakery-retail` and `wholesale-operations` on separate lines. Save the attribute.
3. In **Apps → Groups**, create **Wholesale operations**. In **People → Groups and rules**, choose that group and set **Where** to **Team assignment**, **Condition** to **is** and **Value** to `wholesale-operations`. Preview and set the rule.
4. In **People → Onboard worker**, add **Maia Rangi** at `maia@kettleandcrumb.example` with **Team assignment** set to `wholesale-operations`. Add **Theo Wilson** at `theo@kettleandcrumb.example` with **Team assignment** set to `bakery-retail`. Leave **Employment** blank for this trial. Both are employees.
5. Search **People** for `wholesale-operations`. Maia's row shows the field and Theo's row is filtered out. Clear the search and check **Groups and rules**. Maia joins the wholesale roster automatically. Edit Maia's assignment to `bakery-retail` and the rule removes her. Putting her back in `wholesale-operations` adds her again.
6. Confirm your email again if needed. In **Roles**, choose **Export scoped people**. Open the downloaded JSON and look for Maia's `fields["x.team_assignment"]` value of `"wholesale-operations"`.

This workflow uses Auth's existing rule evaluation when staff are onboarded or edited. The example leaves the wholesale group unassigned to apps. An owner can review the roster before making a separate app assignment.
