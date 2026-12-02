import {temporaryPassesPanel} from './temporary-passes.js'
import {recoveryCasesPanel} from './recovery-cases.js'
import { notificationsPanel } from './notifications.js'
import {refreshPanel} from './refresh-grants.js'
import { requestsPanel } from './access-requests.js'
import { decisionsPanel } from './access-decisions.js'
import { reviewsPanel } from './access-reviews.js'
import type { AuthPageModel, AuthRecovery, AuthUser } from '../model.js'
import { renderLauncher } from './company-apps.js'
import { actionCopy, clientCopy, displayCopy, languageAttributes, languageSelect } from '../display-language.js'
import { followupPanel } from './followup.js'
import { profilePanels } from './profile.js'
import { delegatedTasksPanel } from './delegation.js'
import { asArray, csrfField, dateText, dateValue, emptyState, escape, fullName, hasAdminRole, initials, safeRole, signInSupport } from '../helpers.js'

const amrLabels = (amr?: string[]): string[] => (amr ?? []).map(method => {
  if (method === 'hwk') return 'Passkey'
  if (method === 'pwd') return 'Password'
  if (method === 'email') return 'Email link'
  if (method === 'kerberos') return 'Company desktop sign-in'
  if (method === 'dev') return 'Development identity'
  return method
})

const recoveryActions = (recovery: AuthRecovery, currentUser: AuthUser, isAdmin: boolean, csrf?: string): string => {
  const current = (recovery.person_id ?? recovery.personId) === currentUser.id
  const readyAt = dateValue(recovery.ready_at ?? recovery.readyAt)
  const ready = Boolean(readyAt && readyAt.valueOf() <= Date.now()) || Boolean(recovery.approved_by ?? recovery.approvedBy)
  const controls: string[] = []
  if (current && ready) controls.push(`<form class="button-row" method="post" action="/api/auth/recovery/complete" data-auth-action data-reload="true" data-confirm="Complete recovery and replace this account's passkeys?"><input type="hidden" name="recoveryId" value="${escape(recovery.id)}">${csrfField(csrf)}<button class="danger-button" type="submit">Complete recovery</button></form>`)
  if (current) controls.push(`<form class="button-row" method="post" action="/api/auth/recovery/cancel" data-auth-action data-reload="true"><input type="hidden" name="recoveryId" value="${escape(recovery.id)}">${csrfField(csrf)}<button class="quiet-button" type="submit">Cancel request</button></form>`)
  if (!current && isAdmin) controls.push(`<form class="button-row" method="post" action="/api/auth/recovery/approve" data-auth-action data-reload="true" data-confirm="Approve this passkey recovery?"><input type="hidden" name="recoveryId" value="${escape(recovery.id)}">${csrfField(csrf)}<button class="secondary-button" type="submit">Approve recovery</button></form>`)
  return controls.length ? `<div class="button-row">${controls.join('')}</div>` : '<span class="muted">Waiting for the 72-hour delay or another administrator.</span>'
}

const recoveryCard = (recovery: AuthRecovery, currentUser: AuthUser, isAdmin: boolean, csrf?: string): string => {
  const personId = recovery.person_id ?? recovery.personId
  const current = personId === currentUser.id
  const heading = current ? 'Your recovery request' : recovery.email ? `Recovery for ${recovery.email}` : 'Recovery request'
  const approval = recovery.approved_by ?? recovery.approvedBy ? '<p>Approved by another administrator.</p>' : ''
  return `<div class="data-row"><div><strong>${escape(heading)}</strong><p>Requested ${escape(dateText(recovery.created_at ?? recovery.createdAt))}; available ${escape(dateText(recovery.ready_at ?? recovery.readyAt))}.</p>${approval}</div>${recoveryActions(recovery, currentUser, isAdmin, csrf)}</div>`
}

const languagePanel = (model: AuthPageModel): string => {
  const language = model.displayLanguage ?? 'en'
  const copy = displayCopy(language)
  return `<section class="panel" ${languageAttributes(language)} aria-labelledby="account-language-label" data-action-copy="${clientCopy(language, [...actionCopy, 'invalid_display_language'])}"><form method="post" action="/api/auth/profile/display-language" data-auth-action data-reload="true">${csrfField(model.csrf)}<div class="field"><label id="account-language-label" for="account-language">${copy.language}</label><div class="language-controls">${languageSelect('account-language', language, 'language')}<button class="secondary-button" type="submit">${copy.saveLanguage}</button></div></div></form><div class="notice-panel" data-localized-status role="status" aria-live="polite"></div></section>`
}

export function renderAccountPage(model: AuthPageModel): string {
  const user = model.user ?? model.me ?? null
  if (!user) return '<section class="availability">Sign in to manage your account.</section>'
  const passkeys = asArray(model.passkeys ?? model.methods)
  const recoveries = asArray<AuthRecovery>(model.recoveries)
  const methods = amrLabels(user.amr)
  const hasPendingSelf = recoveries.some(recovery => (recovery.person_id ?? recovery.personId) === user.id)
  const recoveryControl = passkeys.length && !hasPendingSelf
    ? `<form method="post" action="/api/auth/recovery/start" data-auth-action data-reload="true" data-confirm="Request recovery for this account? Every active session will be notified.">${csrfField(model.csrf)}<button class="danger-button" type="submit">Request passkey recovery</button></form>`
    : passkeys.length ? '<p class="muted">A recovery request is already pending for this account.</p>' : '<p class="muted">Register a passkey before requesting recovery.</p>'
  const recoveriesContent = recoveries.length
    ? `<div class="data-list">${recoveries.map(recovery => recoveryCard(recovery, user, model.isAdmin, model.csrf)).join('')}</div>`
    : emptyState('No passkey recovery requests are pending.')
  const adminStep = hasAdminRole(user) && !model.isAdmin
    ? '<div class="availability"><strong>Administrator access is paused.</strong><p>Sign in with a passkey to use administrator pages.</p></div>'
    : ''
  const support = model.installation?.email ? `<p>${signInSupport(model.installation.email)}</p>` : ''
  return `${temporaryPassesPanel(model)}${recoveryCasesPanel(model)}${adminStep}${languagePanel(model)}${renderLauncher(model)}<section class="panel profile-panel"><div class="person-heading"><span class="initials">${escape(initials(user.name) || '•')}</span><div><h2 data-person-name>${escape(fullName(user))}</h2><p>${escape(user.email)}</p>${support}</div></div><div class="field-grid"><div class="field"><span class="form-label">Role</span><span class="field-value">${escape(safeRole(user.role))}</span></div><div class="field"><span class="form-label">This session used</span><span class="field-value">${methods.length ? escape(methods.join(', ')) : 'Not recorded'}</span></div></div></section>${notificationsPanel(model.notifications)}${profilePanels(model)}${refreshPanel(model)}${decisionsPanel(model)}${requestsPanel(model)}${reviewsPanel(model)}${followupPanel(model)}${delegatedTasksPanel(model)}<section class="panel row-panel"><div class="panel-header"><div><h2>Passkey recovery</h2><p>A recovery waits 72 hours unless another administrator approves it. Every active session is notified.</p></div>${recoveryControl}</div>${recoveriesContent}</section>${passwordPanel(model)}`
}

function passwordPanel(model: AuthPageModel): string {
  const password = model.password
  if (!password) return ''
  const action = password.configured ? 'Change password' : 'Set password'
  const status = password.lockedUntil
    ? `<p>Password sign-in is locked until ${escape(dateText(password.lockedUntil))}. You can still sign in with a passkey.</p>`
    : `<p>${password.configured ? 'Your web sign-in password is set.' : 'Your employer has enabled web password sign-in for your group.'}</p>`
  const controls = password.canSet
    ? `<form class="stacked" method="post" action="/api/auth/factors/password/set" data-auth-action data-reload="true">
      ${csrfField(model.csrf)}
      <div class="field"><label for="account-password">New password</label><input id="account-password" name="password" type="password" autocomplete="new-password" minlength="${password.minLength}" maxlength="${password.maxLength}" aria-describedby="account-password-length" required><p id="account-password-length">Use at least ${password.minLength} characters.</p></div>
      <div class="field"><label for="account-password-confirm">Confirm new password</label><input id="account-password-confirm" name="confirmation" type="password" autocomplete="new-password" maxlength="${password.maxLength}" required></div>
      <button class="secondary-button" type="submit">${action}</button>
    </form>`
    : '<p>To set or change your password, sign in with a passkey and confirm your email. <a href="/app/methods">Go to Sign-in methods</a>.</p>'
  return `<section class="panel stacked" aria-labelledby="account-password-heading"><h2 id="account-password-heading">Web password</h2>${status}${controls}</section>`
}
