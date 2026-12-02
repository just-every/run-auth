import {countryPolicyPanel,factorsPanel} from './factors.js'
import {signInBrandingPanel} from './signin-branding.js'
import {devicesPanel} from './devices.js'
import {passwordPanel,passwordPoliciesPanel} from './passwords.js'
import {deliveryPanel} from './delivery.js'
import { domainPolicyPanel } from './domain-policy.js'
import type { AuthPageModel, AuthPasskey, RerTrustKey } from '../model.js'
import { asArray, dateText, emptyState, escape, csrfField } from '../helpers.js'

const passkeyRows = (passkeys: AuthPasskey[], model: AuthPageModel): string => passkeys.length
  ? `<div class="data-list">${passkeys.map((passkey, index) => `<div class="data-row"><strong>Passkey ${index + 1}</strong><span class="data-meta">Added ${escape(dateText(passkey.created_at ?? passkey.createdAt))}</span><span class="data-meta">${passkey.last_used_at ?? passkey.lastUsedAt ? `Last used ${escape(dateText(passkey.last_used_at ?? passkey.lastUsedAt))}` : 'Not used yet'}</span>${(model.user?.amr??[]).includes('hwk')?`<form method="post" action="/api/auth/factors/remove" data-auth-action data-redirect="/signin" data-confirm="Remove this passkey and end all Auth sessions?">${csrfField(model.csrf)}<input type="hidden" name="kind" value="passkey"><input type="hidden" name="id" value="${escape(passkey.id)}"><button class="danger-button" type="submit">Remove passkey ${index + 1}</button></form>`:''}</div>`).join('')}</div>`
  : emptyState('No passkeys are registered for this account.')

// RER Managed trust: who may sign link approvals for this install, and how to withdraw it.
const rerTrustPanel = (model: AuthPageModel): string => {
  if (!model.isAdmin) return ''
  const keys = asArray<RerTrustKey>(model.rerTrust)
  const rows = keys.length ? `<div class="data-list">${keys.map(key => `<div class="data-row"><strong>${escape(key.kid)}</strong><span class="data-meta">${key.source === 'provisioned' ? 'Set by RER when it installed Auth' : `Added ${escape(dateText(key.added_at))}`}</span>${key.withdrawn_at ? `<span class="pill">Withdrawn ${escape(dateText(key.withdrawn_at))}</span>` : `<form class="button-row" method="post" action="/api/auth/rer-trust/withdraw" data-auth-action data-reload="true" data-confirm="Withdraw RER's trust? RER will no longer be able to link apps to this issuer."><input type="hidden" name="kid" value="${escape(key.kid)}">${csrfField(model.csrf)}<button class="danger-button" type="submit">Withdraw trust</button></form>`}</div>`).join('')}</div>` : emptyState('RER cannot link apps to this issuer.')
  return `<section class="panel stacked rer-trust" aria-labelledby="rer-trust-heading"><div class="panel-header"><div><h2 id="rer-trust-heading">RER Managed</h2><p>A trusted RER account key can link the apps it admits to this issuer, without anyone typing a token. Each link is flagged on Apps and announced to administrators. Withdraw it at any time; leaving Managed withdraws it too.</p></div></div>${rows}<form class="inline-form" method="post" action="/api/auth/rer-trust/add" data-auth-action data-reload="true">${csrfField(model.csrf)}<div class="field"><label for="rer-trust-key">RER account key (JSON from RER)</label><textarea id="rer-trust-key" name="key" rows="3" required></textarea></div><button class="secondary-button" type="submit">Trust this RER key</button></form></section>`
}

const abusePanel = (model: AuthPageModel): string => {
  if (!model.isAdmin || !model.abuse) return ''
  const {policy,refusals} = model.abuse
  return `<section class="panel stacked" aria-labelledby="abuse-heading"><div class="panel-header"><div><h2 id="abuse-heading">Attack protection</h2><p>Limit repeated email, passkey, recovery and token attempts for this employer. Token clients have separate allowances. Proved recovery sessions retain their own allowance.</p></div></div><form class="stacked" method="post" action="/api/auth/abuse/configure" data-abuse-autosave>${csrfField(model.csrf)}<div class="field"><label for="abuse-source">Attempts per source</label><input id="abuse-source" name="sourceLimit" type="number" min="1" max="10000" value="${policy.sourceLimit}" required></div><div class="field"><label for="abuse-aggregate">Combined attempts</label><input id="abuse-aggregate" name="aggregateLimit" type="number" min="1" max="100000" value="${policy.aggregateLimit}" required></div><div class="field"><label for="abuse-cooldown">Cooldown seconds</label><input id="abuse-cooldown" name="cooldownSeconds" type="number" min="1" max="300" value="${policy.cooldownSeconds}" required></div><p>Changes save automatically with a passkey and email confirmation within ten minutes. Refused attempts never extend an active cooldown. Existing email delivery safeguards also apply.</p><p role="status" aria-live="polite" data-abuse-save-status>Changes save automatically.</p></form><details><summary>Recent attack refusals</summary>${refusals.length ? `<div class="data-list">${refusals.map(row=>{const detail=JSON.parse(row.detail);return `<div class="data-row"><strong>${escape(detail.door)}</strong><span>${escape(detail.reason)} · retry in ${escape(detail.retryAfter)} seconds</span><span>${escape(dateText(row.created_at))}</span></div>`}).join('')}</div>` : emptyState('No attack refusals recorded.')}</details></section>`
}

function passwordGroupsPanel(model: AuthPageModel): string {
  if (!model.passwordGroups) return ''
  const groups = model.passwordGroups.map(group => `<div class="data-row"><div><strong>${escape(group.name)}</strong><p>${group.enabled ? 'Enabled' : 'Off'}</p></div>
    <form method="post" action="/api/auth/factors/password/group" data-auth-action data-reload="true">
      ${csrfField(model.csrf)}<input type="hidden" name="groupId" value="${escape(group.id)}"><input type="hidden" name="enabled" value="${!group.enabled}">
      <button class="secondary-button" type="submit">${group.enabled ? 'Disable password sign-in' : 'Enable password sign-in'}</button>
    </form></div>`).join('')
  return `<section class="panel stacked" aria-labelledby="password-groups-heading"><h2 id="password-groups-heading">Web password sign-in</h2>
    <p>Enable passwords for selected groups. Members set their own password from My account after signing in with a passkey and confirming their email. Administration still requires a passkey.</p>
    ${groups ? `<div class="data-list">${groups}</div>` : '<p><a href="/app/apps#groups-heading">Create a group on Apps</a> to enable passwords for its members.</p>'}
  </section>`
}

export function renderMethodsPage(model: AuthPageModel): string {
  const passkeys = asArray<AuthPasskey>(model.passkeys ?? model.methods)
  const amr = model.user?.amr ?? model.me?.amr ?? []
  const canEnroll = amr.includes('hwk') || (passkeys.length === 0 && amr.includes('email'))
  const temporaryNotice = amr.includes('tap') ? '<p>You are using a temporary access pass. Confirm your work email, then register your first passkey. This session cannot open apps and ends when enrollment completes.</p>' : ''
  const enrollment = canEnroll
    ? '<button class="primary-button" type="button" data-passkey-enroll>Register a passkey</button>'
    : passkeys.length ? '<p>Sign in with your existing passkey to register another.</p><a class="primary-button" href="/signin?stepup=1&returnTo=%2Fapp%2Fmethods">Sign in with your passkey</a>' : ''
  const currentUser = model.user ?? model.me
  const confirmEmail = `<form method="post" action="/auth/identity/email/request" data-auth-action data-email-request>${csrfField(model.csrf)}<input type="hidden" name="email" value="${escape(currentUser?.email)}"><input type="hidden" name="returnTo" value="/app/methods"><button class="secondary-button" type="submit">Confirm my email</button></form>`
  const authenticate = passkeys.length ? `<button class="secondary-button" type="button" data-passkey-authenticate data-return-to="/app/methods">${amr.includes('hwk') ? 'Confirm with a passkey' : 'Continue with a passkey'}</button>` : ''
  const providers = asArray(model.providers).filter(provider => provider.visible === true && ['google', 'microsoft', 'okta', 'oidc', 'saml'].includes(provider.preset))
  const providerState = providers.length
    ? `<div class="data-list">${providers.map(provider => `<div class="data-row"><strong>${escape(provider.label)}</strong><span></span><span class="pill accent">Available</span></div>`).join('')}</div>`
    : emptyState('No upstream provider configuration is available for this issuer.')
  return `${temporaryNotice}<div class="section-grid"><section class="panel method-panel" id="email-confirmation"><img class="method-door" src="/brand/door-small.webp" alt="" width="60" height="88"><div class="panel-header"><div><h2>Email links</h2><p>Confirm your email in this browser to register a passkey or change settings.</p></div></div>${confirmEmail}</section><section class="panel method-panel"><img class="method-door" src="/brand/door-small.webp" alt="" width="60" height="88"><div class="panel-header"><div><h2>Passkeys</h2><p>Passkeys are bound to this issuer host.</p></div><span class="pill accent">${passkeys.length} registered</span></div><div class="button-row">${enrollment}${authenticate}</div></section></div><section class="panel"><div class="panel-header"><div><h2>Registered passkeys</h2><p>Passkey sign-in must be re-confirmed by email every 30 days.</p></div></div>${passkeyRows(passkeys, model)}</section><section class="panel stacked"><div class="panel-header"><div><h2>Upstream providers</h2><p>Optional identity providers connected to this issuer.</p></div></div>${providerState}</section>${factorsPanel(model)}${countryPolicyPanel(model)}${signInBrandingPanel(model)}${devicesPanel(model)}${passwordGroupsPanel(model)}${passwordPanel(model)}${passwordPoliciesPanel(model)}${domainPolicyPanel(model)}${rerTrustPanel(model)}${deliveryPanel(model.delivery)}${abusePanel(model)}`
}
