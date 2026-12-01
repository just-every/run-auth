import {devicePolicyPanel} from './devices.js'
import {inlineHooksPanel} from './inline-hooks.js'
import {mappingPanel} from './mapping.js'
import type { AuthPageModel, CompanyApp, LauncherApp, WorkforceModel } from '../model.js'
import type { CatalogRecipe } from '../../auth/catalog/recipes.mjs'
import { actionCopy, clientCopy, displayCopy, languageAttributes } from '../display-language.js'
import { asArray, csrfField, emptyState, escape, timeElement } from '../helpers.js'

const post = (action: string, fields: Record<string, string>, label: string, csrf?: string, options: { confirm?: string; danger?: boolean; reload?: boolean } = {}): string =>
  `<form class="button-row" method="post" action="${action}" data-auth-action${options.reload === false ? '' : ' data-reload="true"'}${options.confirm ? ` data-confirm="${escape(options.confirm)}"` : ''}>${Object.entries(fields).map(([name, value]) => `<input type="hidden" name="${name}" value="${escape(value)}">`).join('')}${csrfField(csrf)}<button class="${options.danger ? 'danger-button' : 'secondary-button'}" type="submit">${label}</button></form>`

const field = (id: string, label: string, input: string): string => `<div class="field"><label for="${id}">${label}</label>${input}</div>`
const select = (id: string, name: string, options: Array<[string, string]>): string => `<select id="${id}" name="${name}">${options.map(([value, label]) => `<option value="${escape(value)}">${escape(label)}</option>`).join('')}</select>`

const STATES: Record<string, string> = { verified: 'Verified', pending: 'Pending', failed: 'Failed', blocked: 'Waiting for a decision' }

const provisioningPanel = (app: CompanyApp, model: AuthPageModel): string => {
  const id = { appId: app.id }
  if (!app.provisioning) {
    return `<form class="inline-form" method="post" action="/api/auth/provisioning/connect" data-auth-action data-reload="true"><input type="hidden" name="appId" value="${escape(app.id)}">${csrfField(model.csrf)}${field(`scim-url-${app.id}`, 'SCIM base URL', `<input id="scim-url-${app.id}" name="baseUrl" type="url" placeholder="https://app.example.com/scim/v2" required>`)}${field(`scim-token-${app.id}`, 'Bearer token', `<input id="scim-token-${app.id}" name="token" type="password" autocomplete="off" required>`)}${field(`scim-deprovision-${app.id}`, 'When access ends', select(`scim-deprovision-${app.id}`, 'deprovision', [['deactivate', 'Deactivate the account'], ['delete', 'Delete the account']]))}<label class="checkbox"><input type="checkbox" name="pushGroups" value="true"> Push assigned groups</label><button type="submit">Connect provisioning</button></form>`
  }
  const p = app.provisioning
  const obligations = asArray(app.obligations).slice(0, 20)
  const rows = obligations.map(o => `<tr><td>${escape(o.label ?? o.subject_id)}<div class="data-meta">${escape(o.subject_type)} · ${escape(o.reason)}</div></td><td><span class="mobile-label">State</span><span class="status-pill${o.state === 'verified' ? ' active' : o.state === 'failed' || o.state === 'blocked' ? ' suspended' : ''}">${escape(STATES[o.state] ?? o.state)}</span>${o.overdue ? '<div class="data-meta">Unverified after 15 minutes</div>' : ''}${o.last_error ? `<div class="data-meta">${escape(o.last_error)}</div>` : ''}</td><td><span class="mobile-label">Change</span>${escape(o.operation ?? 'Not yet sent')}</td><td><span class="mobile-label">Event</span>${timeElement(o.event_at)}</td><td><span class="mobile-label">Sent</span>${timeElement(o.dispatched_at)}</td><td><span class="mobile-label">Verified</span>${timeElement(o.verified_at)}</td></tr>`).join('')
  return `<p class="data-meta">${escape(p.baseUrl)} · ${p.deprovision === 'delete' ? 'deletes' : 'deactivates'} accounts when access ends${p.groups ? ' · pushes groups' : ''} · last success ${p.lastSuccessAt ? timeElement(p.lastSuccessAt) : 'never'}${p.lastError ? ` · last error ${escape(p.lastError)}` : ''}</p><div class="button-row">${post('/api/auth/provisioning/test', id, 'Test connection', model.csrf, { reload: false })}${post('/api/auth/provisioning/preview', id, 'Preview changes', model.csrf, { reload: false })}${post('/api/auth/provisioning/sync', id, 'Reconcile now', model.csrf)}${post('/api/auth/provisioning/retry', id, 'Retry failed', model.csrf)}${post('/api/auth/provisioning/disconnect', id, 'Disconnect', model.csrf, { confirm: 'Stop provisioning this app? Accounts already made there stay as they are.', danger: true })}</div><form class="inline-form" method="post" action="/api/auth/provisioning/rotate" data-auth-action data-reload="true"><input type="hidden" name="appId" value="${escape(app.id)}">${csrfField(model.csrf)}${field(`scim-rotate-${app.id}`, 'New bearer token', `<input id="scim-rotate-${app.id}" name="token" type="password" autocomplete="off" required>`)}<button class="secondary-button" type="submit">Replace token</button></form>${rows ? `<div class="table-scroll" tabindex="0" role="region" aria-label="Provisioning for ${escape(app.name)}"><table><thead><tr><th scope="col">Person or group</th><th scope="col">State</th><th scope="col">Change</th><th scope="col">Event</th><th scope="col">Sent</th><th scope="col">Verified</th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}`
}

const networkZonePanel = (app: CompanyApp, model: AuthPageModel): string => {
  const id = escape(app.id), ranges = app.networkZone.ranges
  return `<details class="stacked"><summary>Network zone · ${ranges.length ? `${ranges.length} allowed ${ranges.length === 1 ? 'range' : 'ranges'}` : 'Unrestricted'}</summary>
    <form method="post" action="/api/auth/company-apps/network-zone/preview" class="stacked" data-network-zone>
      <input type="hidden" name="appId" value="${id}">${csrfField(model.csrf)}
      ${field(`network-ranges-${id}`, 'Allowed IPv4 or IPv6 ranges (one per line)', `<textarea id="network-ranges-${id}" name="ranges" rows="3" aria-describedby="network-help-${id}">${escape(ranges.join('\n'))}</textarea>`)}
      <p id="network-help-${id}" class="data-meta">Use CIDR ranges or individual addresses. Leave blank to remove the restriction. Restricted apps require an address verified by the hosting edge.</p>
      ${field(`network-sample-${id}`, 'Sample IP address (optional)', `<input id="network-sample-${id}" name="sampleIp" maxlength="45" placeholder="192.0.2.10">`)}
      <div class="button-row"><button class="secondary-button" type="submit" data-zone-preview>Preview network zone</button><button type="button" data-zone-publish disabled>Publish network zone</button></div>
      <p role="status" data-zone-result></p>
    </form></details>`
}

const appPanel = (app: CompanyApp, workforce: WorkforceModel, model: AuthPageModel): string => {
  const people = asArray(model.people).filter(p => p.status !== 'inactive')
  const assignments = asArray(app.assignments).map(a => `<div class="data-row"><div><strong>${escape(a.label ?? a.id)}</strong><p>${a.type === 'group' ? 'Group' : 'Person'}${a.role ? ` · role ${escape(a.role)}` : ''}</p></div>${post('/api/auth/company-apps/unassign', { appId: app.id, principalType: a.type, principalId: a.id }, 'Remove access', model.csrf, { confirm: `Remove ${a.label ?? 'this'} from ${app.name}?`, danger: true })}</div>`).join('')
  const principals: Array<[string, string]> = [...asArray(workforce.groups).map(g => [`group:${g.id}`, `Group: ${g.name}`] as [string, string]), ...people.map(p => [`person:${p.id}`, p.email] as [string, string])]
  const assign = principals.length ? `<form class="inline-form" method="post" action="/api/auth/company-apps/assign" data-auth-action data-reload="true" data-assign><input type="hidden" name="appId" value="${escape(app.id)}">${csrfField(model.csrf)}${field(`assign-${app.id}`, 'Give access to', select(`assign-${app.id}`, 'principal', principals))}${field(`role-${app.id}`, 'App role (optional)', `<input id="role-${app.id}" name="role" maxlength="80">`)}<button type="submit">Assign</button></form>` : ''
  const sign = `${app.sign === 'both' ? 'Response and assertion' : app.sign === 'assertion' ? 'Assertion' : 'Response'} signed, ${escape(app.digest.toUpperCase())}${app.encryption ? `, encrypted ${escape(app.encryption)}` : ''}`
  const o = app.oidc
  const summary = app.protocol === 'swa' ? 'Password sign-in · Individual credentials' : o
    ? `OpenID Connect · client ID ${escape(o.clientId)} · ${escape(o.authMethod)}${o.requirePkce ? ' with PKCE' : ''} · ${escape(o.subjectType)} subjects · ID tokens ${escape(o.idTokenAlg)}${o.legacyFlows ? ' · implicit and hybrid allowed' : ''}`
    : `SAML · ${escape(app.entityId)} · NameID ${escape(app.nameIdFormat)} · ${sign}${app.idpInitiated ? ' · opens from Auth' : ''}`
  const detail = app.protocol === 'swa' ? escape(app.launchUrl) : o
    ? `Redirects ${o.redirectUris.map(u => escape(u)).join(', ')}${o.postLogoutRedirectUris.length ? ` · after sign-out ${o.postLogoutRedirectUris.map(u => escape(u)).join(', ')}` : ''}${o.frontchannelLogoutUri ? ` · front-channel logout ${escape(o.frontchannelLogoutUri)}` : ''}${o.backchannelLogoutUri ? ` · back-channel logout ${escape(o.backchannelLogoutUri)}` : ''}${o.previousSecretUntil ? ` · previous secret works until ${timeElement(o.previousSecretUntil)}` : ''}`
    : `Consumer ${asArray(app.acs).map(a => escape(`${a.url} (${a.binding})`)).join(', ')} · ${app.slo ? `single logout ${escape(app.slo.url)}` : 'no single logout'} · <a href="/api/auth/company-apps/metadata?id=${encodeURIComponent(app.id)}">Export its metadata</a>`
  const rotate = o && o.authMethod.startsWith('client_secret') ? `<form class="inline-form" method="post" action="/api/auth/oidc-apps/rotate-secret" data-auth-action data-confirm="Make a new client secret? The current one keeps working for the overlap you choose."><input type="hidden" name="appId" value="${escape(app.id)}">${csrfField(model.csrf)}${field(`overlap-${app.id}`, 'Previous secret keeps working for (hours)', `<input id="overlap-${app.id}" name="overlapHours" type="number" min="0" max="168" value="24">`)}<button class="secondary-button" type="submit">Make a new secret</button></form>` : ''
  return `<section class="panel row-panel" aria-labelledby="company-app-${escape(app.id)}"><div class="panel-header"><div><h2 id="company-app-${escape(app.id)}">${escape(app.name)}</h2><p>${summary}${app.recipe ? ` · catalog: ${escape(app.recipe)}` : ''}</p></div>${post('/api/auth/company-apps/remove', { id: app.id }, 'Remove app', model.csrf, { confirm: app.protocol === 'swa' ? `Remove ${app.name}? People lose access through Auth.` : `Remove ${app.name}? People lose access and provisioned accounts are deactivated.`, danger: true })}</div><p class="data-meta">${detail}</p>${rotate}${app.protocol === 'swa' ? '' : mappingPanel(app, model)}<h3>Access</h3>${assignments ? `<div class="data-list">${assignments}</div>` : emptyState('Nobody is assigned yet.')}${assign}${networkZonePanel(app, model)}${devicePolicyPanel(app, model)}${app.protocol === 'swa' ? '' : `<h3>Provisioning</h3>${provisioningPanel(app, model)}`}</section>`
}

const recipeInputs = (workforce: WorkforceModel): string => {
  const inputs = new Map<string, { label: string; example?: string; kind?: string }>()
  for (const recipe of asArray(workforce.catalog)) for (const input of recipe.inputs) if (!inputs.has(input.name)) inputs.set(input.name, input)
  return [...inputs].map(([name, input]) => field(`catalog-${name}`, `${escape(input.label)} (if the app asks)`, input.kind === 'textarea' ? `<textarea id="catalog-${name}" name="${name}" rows="3"></textarea>` : `<input id="catalog-${name}" name="${name}"${input.example ? ` placeholder="${escape(input.example)}"` : ''}>`)).join('')
}

const verificationExpiry = (recipe: CatalogRecipe): string => recipe.verificationStatus === 'Verified'
  ? ` data-verification-expires-at="${recipe.verificationExpiresAt}"`
  : ''

const catalogPanel = (workforce: WorkforceModel, model: AuthPageModel): string => {
  const recipes = asArray(workforce.catalog)
  const list = recipes.map(r => {
    const date = r.verifiedAt === null ? null : new Date(r.verifiedAt).toISOString().slice(0, 10)
    return `<div class="data-row" data-catalog-recipe="${escape(r.id)}"><div><strong>${escape(r.name)}</strong><p>${escape(r.protocols.join(' and '))}${r.provisioning.kind === 'scim' ? ' provisioning' : `; provisioning ${escape(r.provisioning.status ?? r.provisioning.api)}`}.</p><p><span class="status-pill"${verificationExpiry(r)}>${escape(r.verificationStatus)}</span>${date === null ? '' : ` · Last verified <time datetime="${date}">${date}</time>`}</p><details><summary>What it needs</summary><p>${escape(r.edition)}</p><p>${escape(r.permissions)}</p><p>${escape(r.attributes)}</p><p>Test: ${escape(r.testUser)}</p><p>Certificates: ${escape(r.rotation)}</p><p>Limits: ${escape(r.limits)}</p>${r.provisioning.credential ? `<p>Provisioning credential: ${escape(r.provisioning.credential)}</p>` : ''}</details></div></div>`
  }).join('')
  const options = recipes.map(r => {
    const name = escape(r.name)
    const expiry = verificationExpiry(r)
    return `<option value="${escape(r.id)}"${expiry}${expiry ? ` data-verification-name="${name}"` : ''}>${name} · ${escape(r.verificationStatus)}</option>`
  }).join('')
  const picker = `<select id="catalog-recipe" name="recipe">${options}</select>`
  const script = recipes.some(r => r.verificationStatus === 'Verified') ? '<script src="/auth-assets/catalog-status.js" defer></script>' : ''
  return `<section class="panel row-panel" aria-labelledby="catalog-heading"><div class="panel-header"><div><h2 id="catalog-heading">Add from the catalog</h2><p>A recipe fills the app's SAML settings and, where the app offers SCIM, its provisioning connector. Configure the app's side as its recipe says.</p></div></div><div class="data-list">${list}</div><form class="inline-form" method="post" action="/api/auth/catalog/add" data-auth-action data-reload="true">${csrfField(model.csrf)}${field('catalog-recipe', 'App', picker)}${recipeInputs(workforce)}${field('catalog-token', 'SCIM bearer token (optional)', '<input id="catalog-token" name="token" type="password" autocomplete="off">')}<button type="submit">Add app</button></form>${script}</section>`
}

const addPanel = (workforce: WorkforceModel, model: AuthPageModel): string =>
  `<section class="panel stacked" aria-labelledby="add-company-app-heading"><div class="panel-header"><div><h2 id="add-company-app-heading">Add a SAML app</h2><p>Paste the app's SAML metadata, or enter its entity ID and consumer address. Auth reports what it cannot do for the app.</p></div></div><form class="inline-form" method="post" action="/api/auth/company-apps/create" data-auth-action data-reload="true">${csrfField(model.csrf)}${field('company-app-name', 'Name', '<input id="company-app-name" name="name" maxlength="120">')}${field('company-app-metadata', 'Service provider metadata', '<textarea id="company-app-metadata" name="metadata" rows="4"></textarea>')}${field('company-app-entity', 'Entity ID', '<input id="company-app-entity" name="entityId">')}${field('company-app-acs', 'Assertion consumer URL', '<input id="company-app-acs" name="acsUrl" type="url">')}${field('company-app-launch', 'App sign-in URL (optional)', '<input id="company-app-launch" name="launchUrl" type="url">')}${field('company-app-format', 'NameID format', select('company-app-format', 'nameIdFormat', asArray(workforce.nameIdFormats).map(f => [f, f])))}${field('company-app-sign', 'Sign', select('company-app-sign', 'sign', [['response', 'Response'], ['assertion', 'Assertion'], ['both', 'Both']]))}${field('company-app-digest', 'Algorithm', select('company-app-digest', 'digest', [['sha256', 'RSA-SHA256'], ['sha512', 'RSA-SHA512']]))}${field('company-app-encryption', 'Encrypt assertions', select('company-app-encryption', 'encryption', [['', 'No'], ['aes256-gcm', 'AES-256-GCM'], ['aes128-cbc', 'AES-128-CBC']]))}${field('company-app-attributes', 'Attributes (name=email, name, first_name, last_name, person_id, role or groups; one per line)', '<textarea id="company-app-attributes" name="attributes" rows="3">email=email</textarea>')}<label class="checkbox"><input type="checkbox" name="idpInitiated" value="true"> Let people open it from Auth</label><button type="submit">Add app</button></form></section>`

const providerPanel = (workforce: WorkforceModel, model: AuthPageModel): string => {
  const owner = (model.user ?? model.me)?.role === 'owner'
  const keys = asArray(workforce.samlKeys).map(k => `<div class="data-row"><div><strong>${k.state === 'active' ? 'Signing now' : k.state === 'next' ? 'Published, not yet signing' : 'Previous, still published'}</strong><p>Created ${timeElement(k.createdAt)}</p></div>${owner && k.state === 'next' ? post('/api/auth/saml-keys/activate', { kid: k.kid }, 'Start signing with it', model.csrf, { confirm: 'Sign with this certificate now? Apps must already trust it.' }) : ''}${owner && k.state !== 'active' ? post('/api/auth/saml-keys/retire', { kid: k.kid }, 'Stop publishing', model.csrf, { danger: true, confirm: 'Remove this certificate from Auth\'s metadata?' }) : ''}</div>`).join('')
  const idp = workforce.idp
  return `<section class="panel row-panel" aria-labelledby="idp-heading"><div class="panel-header"><div><h2 id="idp-heading">Auth as your SAML identity provider</h2><p>Entity ID ${escape(idp.entityId)} · sign-in ${escape(idp.ssoUrl)} · single logout ${escape(idp.sloUrl)} · <a href="${escape(idp.metadataUrl)}">Metadata</a></p></div>${owner ? post('/api/auth/saml-keys/stage', {}, 'Publish a new certificate', model.csrf) : ''}</div>${keys ? `<div class="data-list">${keys}</div>` : emptyState('A signing certificate is made the first time an app reads the metadata.')}</section>`
}

const groupsPanel = (workforce: WorkforceModel, model: AuthPageModel): string => {
  const groups = asArray(workforce.groups).map(g => `<div class="data-row"><div><strong>${escape(g.name)}</strong><p>${g.members.length ? g.members.map(m => escape(m.email)).join(', ') : 'No members'}</p></div><div class="button-row">${g.members.map(m => post('/api/auth/groups/remove', { groupId: g.id, personId: m.id }, `Remove ${escape(m.email)}`, model.csrf)).join('')}<form class="inline-form" method="post" action="/api/auth/groups/add" data-auth-action data-reload="true"><input type="hidden" name="groupId" value="${escape(g.id)}">${csrfField(model.csrf)}${field(`group-add-${g.id}`, 'Add by email', `<input id="group-add-${g.id}" name="email" type="email" required>`)}<button class="secondary-button" type="submit">Add</button></form>${post('/api/auth/groups/delete', { id: g.id }, 'Delete group', model.csrf, { danger: true, confirm: `Delete ${g.name}? Apps assigned to it lose these people.` })}</div></div>`).join('')
  return `<section class="panel row-panel" aria-labelledby="groups-heading"><div class="panel-header"><div><h2 id="groups-heading">Groups</h2><p>Assign a group to an app and everyone in it gets access; provisioning follows membership.</p></div></div>${groups ? `<div class="data-list">${groups}</div>` : emptyState('No groups yet.')}<form class="inline-form" method="post" action="/api/auth/groups/create" data-auth-action data-reload="true">${csrfField(model.csrf)}${field('group-name', 'Group name', '<input id="group-name" name="name" maxlength="80" required>')}<button type="submit">Create group</button></form></section>`
}

const oidcPanel = (workforce: WorkforceModel, model: AuthPageModel): string =>
  `<section class="panel stacked" aria-labelledby="add-oidc-app-heading"><div class="panel-header"><div><h2 id="add-oidc-app-heading">Add an OpenID Connect app</h2><p>For SaaS, web and native apps that sign in with OpenID Connect. A client secret is shown once.</p></div></div><form class="inline-form" method="post" action="/api/auth/oidc-apps/create" data-auth-action>${csrfField(model.csrf)}${field('oidc-name', 'App name', '<input id="oidc-name" name="name" maxlength="120" required>')}${field('oidc-redirects', 'Redirect URIs (one per line)', '<textarea id="oidc-redirects" name="redirectUris" rows="2" required></textarea>')}${field('oidc-launch', 'App sign-in URL (optional)', '<input id="oidc-launch" name="launchUrl" type="url">')}${field('oidc-method', 'Client authentication', select('oidc-method', 'authMethod', asArray(workforce.oidcMethods).map(m => [m, m === 'none' ? 'none (public app, PKCE required)' : m])))}${field('oidc-jwks', 'Public keys (JWKS, for private_key_jwt)', '<textarea id="oidc-jwks" name="jwks" rows="2"></textarea>')}${field('oidc-subject', 'Subject', select('oidc-subject', 'subjectType', [['pairwise', 'Pairwise (different for each app)'], ['public', 'Public (the person ID)']]))}${field('oidc-logout', 'After sign-out redirect URIs (optional)', '<textarea id="oidc-logout" name="postLogoutRedirectUris" rows="2"></textarea>')}${field('oidc-front', 'Front-channel logout URI (optional)', '<input id="oidc-front" name="frontchannelLogoutUri" type="url">')}${field('oidc-back', 'Back-channel logout URI (optional)', '<input id="oidc-back" name="backchannelLogoutUri" type="url">')}${field('oidc-attributes', 'Extra claims (name=source; one per line)', '<textarea id="oidc-attributes" name="attributes" rows="2"></textarea>')}<label class="checkbox"><input type="checkbox" name="requirePkce" value="true"> Require PKCE</label><label class="checkbox"><input type="checkbox" name="legacyFlows" value="true"> Allow the implicit and hybrid flows (legacy apps only)</label><button type="submit">Add app</button></form></section>`

const swaPanel = (model: AuthPageModel): string =>
  `<section class="panel stacked" aria-labelledby="add-swa-app-heading"><div class="panel-header"><div><h2 id="add-swa-app-heading">Add a password-only app</h2><p>Enter the exact sign-in URL and CSS selectors for the username and password fields in the app’s sign-in form.</p></div></div><form class="inline-form" method="post" action="/api/auth/company-apps/swa/create" data-auth-action data-reload="true">${csrfField(model.csrf)}
  ${field('swa-app-name', 'App name', '<input id="swa-app-name" name="name" maxlength="120" required>')}
  ${field('swa-app-url', 'Exact sign-in URL', '<input id="swa-app-url" name="launchUrl" type="url" maxlength="2048" required>')}
  ${field('swa-user-selector', 'Username field selector', '<input id="swa-user-selector" name="usernameSelector" maxlength="256" placeholder="#username" required>')}
  ${field('swa-pass-selector', 'Password field selector', '<input id="swa-pass-selector" name="passwordSelector" maxlength="256" placeholder="#password" required>')}
  <button type="submit">Add password-only app</button></form></section>`

const eventsPanel = (model: AuthPageModel): string => {
  const events = model.events
  if (!events) return ''
  const rows = asArray(events.subscriptions).filter(x => x.status === 'active').map(x => `<div class="data-row"><div><strong>${escape(x.url)}</strong><p>${x.types.includes('*') ? 'All events' : x.types.map(type => escape(type)).join(', ')} · ${escape(Object.entries(x.deliveries).map(([state, n]) => `${n} ${state}`).join(', ') || 'nothing sent yet')}</p></div><div class="button-row">${post('/api/auth/events/rotate-secret', { id: x.id }, 'Make a new secret', model.csrf, { reload: false, confirm: 'Make a new signing secret? Deliveries carry the old signature too for 24 hours.' })}${post('/api/auth/events/disable', { id: x.id }, 'Stop', model.csrf, { danger: true, confirm: 'Stop sending events to this address?' })}</div></div>`).join('')
  return `<section class="panel row-panel" aria-labelledby="events-heading"><div class="panel-header"><div><h2 id="events-heading">Event subscriptions</h2><p>Signed lifecycle events (people, groups, assignments, provisioning, recovery and policy) sent to an HTTPS endpoint as they happen; a subscriber catches up from <code>/api/auth/events</code> with its read key.</p></div></div>${rows ? `<div class="data-list">${rows}</div>` : emptyState('No subscriptions yet.')}<form class="inline-form" method="post" action="/api/auth/events/subscribe" data-auth-action>${csrfField(model.csrf)}${field('event-url', 'Endpoint URL', '<input id="event-url" name="url" type="url" placeholder="https://hooks.example.com/auth" required>')}${field('event-types', 'Events', `<select id="event-types" name="types" multiple size="6"><option value="*" selected>All events</option>${asArray(events.types).map(type => `<option value="${escape(type)}">${escape(type)}</option>`).join('')}</select>`)}<button type="submit">Subscribe</button></form></section>`
}

const bookmarksPanel = (workforce: WorkforceModel, model: AuthPageModel): string => {
  const rows = asArray(workforce.bookmarks).map(b => `<div class="data-row"><div><strong>${escape(b.icon)} ${escape(b.name)}</strong><p>${escape(b.group_name)} · ${escape(b.url)}</p></div>${post('/api/auth/bookmarks/remove', {id:b.id}, 'Remove bookmark', model.csrf)}</div>`).join('')
  return `<section class="panel stacked" aria-labelledby="bookmarks-heading"><h2 id="bookmarks-heading">Group bookmarks</h2><p>Links without credentials or sign-in assertions. Only current members of the assigned group see them.</p>${rows ? `<div class="data-list">${rows}</div>` : emptyState('No bookmarks yet.')}<form class="inline-form" method="post" action="/api/auth/bookmarks/create" data-auth-action data-reload="true">${csrfField(model.csrf)}${field('bookmark-name','Bookmark name','<input id="bookmark-name" name="name" maxlength="120" required>')}${field('bookmark-url','Bookmark URL','<input id="bookmark-url" name="url" type="url" required>')}${field('bookmark-icon','Bookmark icon','<input id="bookmark-icon" name="icon" value="↗" maxlength="12" required>')}${field('bookmark-group','Bookmark group',select('bookmark-group','groupId',asArray(workforce.groups).map(g=>[g.id,g.name])))}<button type="submit">Add bookmark</button></form></section>`
}

export function renderCompanyApps(model: AuthPageModel): string {
  const workforce = model.workforce
  if (!workforce) return ''
  const apps = asArray(workforce.companyApps).filter(a => a.status === 'active')
  return `<h2>Company apps</h2>${apps.length ? apps.map(app => appPanel(app, workforce, model)).join('') : emptyState('No company apps yet. Add an app below.')}<div class="section-grid">${catalogPanel(workforce, model)}${addPanel(workforce, model)}</div><div class="section-grid">${oidcPanel(workforce, model)}${eventsPanel(model)}</div>${swaPanel(model)}${inlineHooksPanel(model)}<div class="section-grid">${groupsPanel(workforce, model)}${bookmarksPanel(workforce, model)}${providerPanel(workforce, model)}</div>`
}

const swaCredentialForm = (app: LauncherApp, model: AuthPageModel): string => {
  const id = escape(app.id)
  return `<details><summary>${app.credentialSaved ? 'Replace saved sign-in' : 'Save app sign-in'}</summary>
  <form class="stacked" method="post" action="/api/auth/launcher/swa/save" data-auth-action data-reload="true"><input type="hidden" name="appId" value="${id}">${csrfField(model.csrf)}
  ${field(`swa-user-${id}`, 'App username', `<input id="swa-user-${id}" name="username" autocomplete="off" maxlength="1024" required>`)}
  ${field(`swa-pass-${id}`, 'App password', `<input id="swa-pass-${id}" name="password" type="password" autocomplete="off" maxlength="4096" required>`)}
  <button type="submit">Save sign-in</button></form></details>`
}

// Employees keep their own preferences; every open rechecks current access.
export function renderLauncher(model: AuthPageModel): string {
  const apps = asArray(model.launcher)
  const language = model.displayLanguage ?? 'en'
  const copy = displayCopy(language)
  const states: Record<string, string> = {
    'before-start': copy['before-start'], ready: copy.ready, unassigned: copy.unassigned,
    denied: copy.denied, expired: copy.expired, unprovisioned: copy.unprovisioned,
    'connector-blocked': copy['connector-blocked'],
  }
  const formatDate = new Intl.DateTimeFormat(language, { dateStyle: 'medium', timeStyle: 'long', timeZone: 'UTC' })
  const tiles = apps.map(app => {
    const passwordApp = app.kind === 'swa'
    const ready = app.state === 'ready'
    const status = passwordApp && ready ? (app.credentialSaved ? copy.swaSaved : copy.swaNeedsPassword) : states[app.state] ?? app.state
    const role = app.role ? copy.appRole.replace('{role}', () => `<bdi>${escape(app.role)}</bdi>`) : ''
    const date = app.availableFrom ? new Date(app.availableFrom) : null
    const availability = date ? copy.availableFrom.replace('{date}', () =>
      `<time datetime="${date.toISOString()}"><bdi>${escape(formatDate.format(date))}</bdi></time>`) : ''
    const details = app.kind === 'bookmark' ? copy.bookmark : [escape(status), role].filter(Boolean).join(' · ')
    const description = [details, availability, app.lastUsedAt ? copy.recentlyOpened : ''].filter(Boolean).join(' · ')
    const favorite = app.state === 'ready' || app.favorite
      ? post('/api/auth/launcher/favorite', { id: app.id, favorite: String(!app.favorite) }, app.favorite ? copy.favoriteRemove : copy.favoriteAdd, model.csrf) : ''
    const open = app.launch && (!passwordApp || app.credentialSaved) ? `<a class="secondary-button" href="/api/auth/launcher/open?id=${escape(app.id)}"${passwordApp ? ' target="_blank" rel="noopener noreferrer"' : ''}>${copy.open}</a>`
      : ready && !passwordApp ? `<span class="muted">${copy.signInFromApp}</span>` : ''
    const request = app.requestable && app.state !== 'ready'
      ? `<a href="#request-app-access" data-launcher-request="${escape(app.id)}">${copy.requestAccess}</a>` : ''
    return `<div class="data-row" data-launcher-tile data-name="${escape(app.name.toLowerCase())}" data-favorite="${app.favorite}" data-recent="${app.lastUsedAt ?? 0}"><div><strong><bdi>${app.icon ? `${escape(app.icon)} ` : ''}${escape(app.name)}</bdi></strong><p>${description}</p></div><div class="button-row">${passwordApp && ready ? swaCredentialForm(app, model) : ''}${favorite}${open}${request}</div></div>`
  }).join('')
  const chrome = apps.some(a => a.kind === 'swa' && a.state === 'ready') ? '<details><summary>Set up Chrome sign-in</summary><p>In Chrome, open <code>chrome://extensions</code>, enable Developer mode, choose Load unpacked, and select <code>extensions/chrome</code> from your Auth checkout. Select Auth sign-in in the toolbar and connect your Auth site. Keep this tab open. On the app’s sign-in page, select Fill and sign in in the extension.</p></details>' : ''
  const filters = [['all', copy.allApps], ['favorites', copy.favorites], ['recent', copy.recent]]
    .map(([value, label]) => `<option value="${value}">${label}</option>`).join('')
  return `<section class="panel row-panel" ${languageAttributes(language)} aria-labelledby="launcher-heading" data-launcher data-action-copy="${clientCopy(language, [...actionCopy, 'launcher_access_unavailable'])}"><div class="panel-header"><div><h2 id="launcher-heading">${copy.launcherTitle}</h2><p>${copy.launcherDescription}</p></div></div>${chrome}<div class="field-grid">${field('launcher-search', copy.searchApps, '<input id="launcher-search" type="search" dir="auto" data-launcher-search>')}${field('launcher-filter', copy.showApps, `<select id="launcher-filter" data-launcher-filter>${filters}</select>`)}</div><div class="notice-panel" data-localized-status role="status" aria-live="polite"></div><div class="data-list">${tiles}</div><p data-launcher-empty${apps.length ? ' hidden' : ''}>${copy.noApps}</p>${model.requests?.policies.length ? `<a href="#request-app-access">${copy.requestAnother}</a>` : ''}</section>`
}
