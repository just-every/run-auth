import type { AuthProvider, SignInPageModel } from '../model.js'
import { csrfField, escape, hostLabel, localReturnTo, noticeBox } from '../helpers.js'
import { brandLockup, documentHead } from '../shell.js'

const providerAction = (provider: AuthProvider): string | null => {
  if (!['google', 'microsoft', 'okta', 'oidc', 'saml'].includes(provider.preset)) return null
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(provider.id)) return null
  const expected = `/auth/${provider.preset === 'saml' ? 'saml' : 'oidc'}/${provider.id}/start`
  return provider.startPath === expected ? expected : null
}

export function renderSignInPage(model: SignInPageModel): string {
  const returnTo = localReturnTo(model.returnTo)
  const recoveryPath = `/signin?password-recovery=1&returnTo=${encodeURIComponent(returnTo)}`
  const title = model.passwordRecovery ? 'Reset or unlock your password' : 'Sign in to Auth'
  const notice = model.notice ? noticeBox(model.notice) : ''
  const providers = (model.providers ?? []).flatMap(provider => {
    if (provider.visible !== true) return []
    const action = providerAction(provider)
    return action ? [{ provider, action }] : []
  })
  const providerForms = providers.map(({ provider, action }) => `<form class="provider-form" method="post" action="${escape(action)}"><input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}<button class="secondary-button" type="submit">Continue with ${escape(provider.label)}</button></form>`).join('')
  const providerContent = providerForms ? `<div class="provider-list" role="group" aria-label="Configured sign-in providers">${providerForms}</div><div class="signin-divider"><span>or</span></div>` : ''
  const emailAction = model.passwordRecovery ? '/auth/identity/password/email' : '/auth/identity/email/request'
  const emailForm = `<form method="post" action="${emailAction}" data-auth-action data-email-request><input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}<label for="signin-email">Email address</label><input id="signin-email" type="email" name="email" autocomplete="email" maxlength="254" required><button class="primary-button" type="submit">${model.passwordRecovery ? 'Email me a confirmation link' : 'Email me a sign-in link'}</button></form>`
  const passwordSignIn = model.passwordsEnabled ? `<details><summary>Use a workforce password</summary><form method="post" action="/auth/identity/password/sign-in" data-password-sign-in><input type="hidden" name="returnTo" value="${escape(returnTo)}"><label for="password-email">Work email</label><input id="password-email" type="email" name="email" autocomplete="username" maxlength="254" required><label for="signin-password">Password</label><input id="signin-password" type="password" name="password" autocomplete="current-password" maxlength="1024" required><button type="submit">Sign in with password</button></form><p><a href="${escape(recoveryPath)}">Reset or unlock your password</a></p></details>` : ''
  const passwordRecovery = `<form method="post" action="/auth/identity/password/verify" data-password-recovery="reset"><label for="new-password">New password</label><input id="new-password" name="password" type="password" autocomplete="new-password" aria-describedby="new-password-length" minlength="12" maxlength="1024" required><p id="new-password-length">Use at least 12 characters. Resetting ends your password-based Auth sessions.</p><button type="submit">Set or reset with passkey</button></form><form method="post" action="/auth/identity/password/verify" data-password-recovery="unlock"><button type="submit">Unlock with passkey</button></form>`
  const content = model.passwordRecovery
    ? `${model.passwordEmailConfirmed ? passwordRecovery : emailForm}<p class="signin-host"><a href="/signin?stepup=1&amp;returnTo=${encodeURIComponent(returnTo)}">Back to sign in</a></p>`
    : `${providerContent}${emailForm}<details><summary>Use a temporary access pass</summary><form method="post" action="/auth/identity/temporary-pass" data-auth-action data-redirect="/app/methods"><label for="temporary-pass">Temporary access pass</label><input id="temporary-pass" name="pass" type="password" autocomplete="off" required><button class="secondary-button">Continue to enrollment</button></form></details>${passwordSignIn}<div class="signin-divider"><span>or</span></div><button class="secondary-button" type="button" data-passkey-authenticate data-return-to="${escape(returnTo)}">Continue with a passkey</button><p class="signin-host"><a href="/privacy">Privacy</a></p>`
  const description = model.passwordRecovery
    ? model.passwordEmailConfirmed ? 'Use a passkey registered to this account.' : 'Confirm your work email in this browser, then use your registered passkey.'
    : `Use your email address or a passkey for ${escape(hostLabel(model.issuer))}.`
  return `<!doctype html><html lang="en"><head>${documentHead(`${model.passwordRecovery ? title : 'Sign in'} — Auth`)}</head><body><main class="app-signin"><img class="signin-door" src="/brand/door.webp" alt="" width="620" height="910"><section class="signin-card" aria-labelledby="signin-title">${brandLockup()}<h1 id="signin-title">${title}</h1><p>${description}</p>${notice}<div class="notice-list"><div class="notice-panel" data-auth-status data-kind="info" role="status" aria-live="polite"></div></div>${content}</section></main></body></html>`
}
