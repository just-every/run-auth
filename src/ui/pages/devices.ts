import type {AuthPageModel, CompanyApp} from '../model.js'
import {csrfField, dateText, emptyState, escape} from '../helpers.js'

export interface DevicesModel {
 issuer: string
 devices: {
  id: string
  label: string
  email: string
  checked_at: number | null
  revoked_at: number | null
  own: number
  current_session: number
  pairing_id: string | null
  can_revoke: boolean
 }[]
}

export function devicesPanel(model: AuthPageModel): string {
 const inventory=model.devices
 if(!inventory)return ''
 const csrf=csrfField(model.csrf),passkey=(model.user?.amr??[]).includes('hwk')
 const rows=inventory.devices.map(device=>{
  const status=device.revoked_at?'Trust revoked':device.current_session?'Paired to this sign-in':device.own?'Paired to another sign-in':'Enrolled'
  const canRemove=passkey&&!device.revoked_at&&(device.own||device.can_revoke)
  const action=device.own?'remove':'revoke',button=device.own?'Remove device':'Revoke trust'
  const watch=device.pairing_id?`<p>Keep this command running on the paired device while using protected apps.</p><p><code style="overflow-wrap:anywhere">node ./linux-device.mjs watch ${escape(inventory.issuer)} --pairing ${escape(device.pairing_id)}</code></p>`:''
  return `<div class="data-row"><div><strong>${escape(device.label)}</strong><p>${model.isAdmin?escape(device.email)+' · ':''}${status}</p><p class="data-meta">${device.checked_at?`Last signed check-in ${escape(dateText(device.checked_at))}`:'No signed check-in yet'}</p>${watch}</div>${canRemove?`<form method="post" action="/api/auth/devices/${action}" data-auth-action data-reload="true" data-confirm="End trust for this connector key?">${csrf}<input type="hidden" name="id" value="${escape(device.id)}"><button class="danger-button" type="submit">${button}</button></form>`:''}</div>`
 }).join('')
 const pair=passkey?`<p>Pair in the browser you use to open company apps. Confirm your email and passkey above within ten minutes of pairing.</p><form method="post" action="/api/auth/devices/pair/start" data-auth-action data-device-pair-start>${csrf}<button class="secondary-button" type="submit">Start Linux enrollment</button><div data-device-pair-command hidden><p>Run this in the directory where you downloaded the connector. Paste its response below within five minutes.</p><code data-device-command style="overflow-wrap:anywhere"></code></div></form><form class="stacked" method="post" action="/api/auth/devices/pair/finish" data-auth-action data-reload="true" data-device-pair-finish hidden>${csrf}<input type="hidden" name="pairing"><div class="field"><label for="linux-device-label">Device name</label><input id="linux-device-label" name="label" maxlength="80" required></div><div class="field"><label for="linux-device-response">Pairing response</label><textarea id="linux-device-response" name="response" rows="2" autocomplete="off" required></textarea></div><button class="secondary-button" type="submit">Pair Linux device</button></form>`:'<p>Sign in with your passkey to pair a Linux device.</p>'
 return `<section class="panel stacked" aria-labelledby="linux-devices-heading"><div class="panel-header"><div><h2 id="linux-devices-heading">Linux devices</h2><p>A signed connector check-in lets this sign-in open apps that require Linux device trust.</p></div></div>${model.deviceTrustContinue?`<p><a class="secondary-button" href="${escape(model.deviceTrustContinue)}">Continue to your app after pairing</a></p>`:''}${model.deviceTrustRequired?'<p role="status">This app requires a paired Linux device with a recent check-in. Pair this sign-in or restart the connector, then open the app again.</p>':''}<p><a download href="/auth-assets/linux-device.mjs">Download the Linux connector</a> (Node.js 22 or later).</p>${pair}${rows?`<div class="data-list">${rows}</div>`:emptyState('No Linux devices enrolled.')}</section>`
}

export function devicePolicyPanel(app: CompanyApp,model: AuthPageModel): string {
 if(!app.oidc)return ''
 const current=app.oidc.deviceMaxAgeSeconds,id=escape(app.id)
 return `<details><summary>Linux device trust${current?` · required every ${current} seconds`:''}</summary><p>Require a signed check-in from the Linux connector paired to the browser session. Enabling this policy ends offline grants for this app. The app manages sessions it has already opened.</p><form class="inline-form" method="post" action="/api/auth/devices/policy" data-auth-action data-reload="true">${csrfField(model.csrf)}<input type="hidden" name="appId" value="${id}"><div class="field"><label for="device-policy-${id}">Device trust</label><select id="device-policy-${id}" name="enabled"><option value="false"${current?'':' selected'}>Optional</option><option value="true"${current?' selected':''}>Required</option></select></div><div class="field"><label for="device-age-${id}">Maximum check-in age (seconds)</label><input id="device-age-${id}" name="maxAgeSeconds" type="number" min="5" max="900" value="${current??300}" required></div><button class="secondary-button" type="submit">Save device trust policy</button></form></details>`
}
