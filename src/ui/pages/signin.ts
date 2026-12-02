import { brandingFor } from '../../auth/branding.mjs'
import type { AuthProvider, SignInPageModel } from '../model.js'
import { csrfField, escape, hostLabel, localReturnTo, noticeBox, signInSupport } from '../helpers.js'
import { brandLockup, documentHead } from '../shell.js'
import { actionCopy, clientCopy, displayCopy, languageAttributes, languageSelect } from '../display-language.js'

const signInClientCopy = [...actionCopy, 'emailSent', 'waiting', 'passkeyUnsupported', 'passkeyCanceled',
  'reproof', 'invalid_passkey', 'invalidCountryPasskey', 'account_unavailable', 'required_provider', 'upstream_proof_expired',
  'temporaryPassRefused', 'temporary_pass_person_mismatch', 'temporary_pass_rate_limited',
  'email_rate_limited', 'rate_limited', 'email_delivery_failed', 'mail_off'] as const

export const signInHeading = (branding: SignInPageModel['branding']): string => `Sign in to ${branding?.name ?? 'Auth'}`
export const signInWelcome = (branding: SignInPageModel['branding']): string =>
  branding?.welcome ? `<p class="signin-welcome">${escape(branding.welcome)}</p>` : ''

const providerAction = (provider: AuthProvider): string | null => {
  if (!['google', 'microsoft', 'okta', 'oidc', 'saml'].includes(provider.preset)) return null
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(provider.id)) return null
  const expected = `/auth/${provider.preset === 'saml' ? 'saml' : 'oidc'}/${provider.id}/start`
  return provider.startPath === expected ? expected : null
}

export function renderSignInPage(model: SignInPageModel): string {
  const returnTo = localReturnTo(model.returnTo ?? '/setup')
  const recoveryPath = `/signin?password-recovery=1&returnTo=${encodeURIComponent(returnTo)}`
  const brand = brandingFor(model.organizationId)
  const language = model.language ?? 'en'
  const copy = displayCopy(language)
  const notice = (model.notice || model.reproof === '1') ? noticeBox(model.notice || copy.reproof) : ''
  const preserved = Object.entries({ returnTo: model.returnTo === undefined ? undefined : returnTo, reproof: model.reproof, stepup: model.stepup, reauth: model.reauthenticate ? '1' : undefined, 'password-recovery': model.passwordRecovery ? '1' : undefined })
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([key, value]) => `<input type="hidden" name="${key}" value="${escape(value)}">`).join('')
  const selector = `<form class="signin-language" method="get" action="/signin">${preserved}<label for="signin-language">${copy.language}</label><div class="language-controls">${languageSelect('signin-language', language)}<button class="secondary-button" type="submit">${copy.applyLanguage}</button></div></form>`
  const providers = (model.providers ?? []).flatMap(provider => {
    if (provider.visible !== true) return []
    const action = providerAction(provider)
    return action ? [{ provider, action }] : []
  })
  const providerForms = providers.map(({ provider, action }) => `<form class="provider-form" method="post" action="${escape(action)}"><input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}<button class="secondary-button" type="submit">${escape(copy.provider.replace('{provider}', () => provider.label))}</button></form>`).join('')
  const desktopForm = model.desktopSso ? `<form class="provider-form" method="post" action="/auth/identity/desktop/start"><input type="hidden" name="returnTo" value="${escape(returnTo)}"><button class="secondary-button" type="submit">Continue with company desktop sign-in</button></form>` : ''
  const providerContent = providerForms || desktopForm ? `<div class="provider-list" role="group" aria-label="${copy.providers}">${desktopForm}${providerForms}</div><div class="signin-divider"><span>${copy.or}</span></div>` : ''
  const emailForm = `<form method="post" action="/auth/identity/email/request" data-auth-action data-email-request><input type="hidden" name="returnTo" value="${escape(model.passwordRecovery ? recoveryPath : returnTo)}">${csrfField(model.csrf)}<label for="signin-email">${copy.email}</label><input dir="ltr" id="signin-email" type="email" name="email" autocomplete="email" maxlength="254" required><button class="primary-button" type="submit">${model.passwordRecovery ? 'Email me a confirmation link' : copy.sendLink}</button></form>`
  const otherMethods = emailForm + `<details><summary>${copy.useTemporaryPass}</summary><form method="post" action="/auth/identity/temporary-pass" data-auth-action data-redirect="/app/methods"><label for="temporary-pass">${copy.temporaryPass}</label><input dir="ltr" id="temporary-pass" name="pass" type="password" autocomplete="off" required><button class="secondary-button">${copy.continueEnrollment}</button></form></details><div class="signin-divider"><span>${copy.or}</span></div>`
  const passwordForm = model.passwordEnabled ? `<details><summary>${model.passwordRecoveryEnabled ? 'Use a workforce password' : 'Use a password'}</summary>
    <form method="post" action="${model.passwordRecoveryEnabled ? '/auth/identity/password/sign-in' : '/auth/identity/password'}" data-auth-action data-password-signin>
      <input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}
      <label for="password-email">Work email address</label><input id="password-email" type="email" dir="ltr" name="email" autocomplete="username" maxlength="254" required>
      <label for="signin-password">Password</label><input id="signin-password" name="password" type="password" dir="ltr" autocomplete="current-password" maxlength="1024" required>
      <button class="secondary-button" type="submit">Sign in with password</button>
    </form>
    ${model.passwordRecoveryEnabled ? `<p><a href="${escape(recoveryPath)}">Reset or unlock your password</a></p>` : ''}
  </details>` : ''
  const recoveryForms = `<form method="post" action="/auth/identity/password/verify" data-password-recovery="reset"><label for="new-password">New password</label><input id="new-password" name="password" type="password" dir="ltr" autocomplete="new-password" aria-describedby="new-password-length" minlength="12" maxlength="1024" required><p id="new-password-length">Your employer’s password policy applies. Resetting ends your password-based Auth sessions.</p><button type="submit">Set or reset with passkey</button></form><form method="post" action="/auth/identity/password/verify" data-password-recovery="unlock"><button type="submit">Unlock with passkey</button></form>`
  const recoveryTitle = 'Reset or unlock your password'
  const recoveryDescription = model.passwordEmailConfirmed ? 'Use a passkey registered to this account.' : 'Confirm your work email in this browser, then use your registered passkey.'
  const recoveryContent = `${model.passwordEmailConfirmed ? recoveryForms : emailForm}<p class="signin-host"><a href="/signin?stepup=1&amp;returnTo=${encodeURIComponent(returnTo)}">${copy.backToSignIn}</a></p>`
  const passkeyOnly = model.passkeyOnly || model.passkeyStepUp
  const support = model.installation?.email ? `<p class="signin-host">${signInSupport(model.installation.email)}</p>` : ''
  return `<!doctype html><html ${languageAttributes(language)}><head>${documentHead(model.passwordRecovery ? recoveryTitle : model.passkeyStepUp ? 'Use your passkey — Auth' : model.branding || brand.name !== 'Auth' ? copy.brandedSignIn.replace('{employer}', () => model.branding?.name ?? brand.name) : copy.signIn, brand)}</head><body><main class="app-signin"><img class="signin-door" src="/brand/door.webp" alt="" width="620" height="910"><section class="signin-card" aria-labelledby="signin-title"${language === 'en' ? '' : ` data-signin-copy="${clientCopy(language, signInClientCopy)}"`}>${brandLockup('div', copy.brand, brand)}${selector}<h1 id="signin-title">${model.passwordRecovery ? recoveryTitle : model.passkeyStepUp ? 'Use your passkey' : model.passkeyOnly ? copy.countryHeading : model.branding || brand.name !== 'Auth' ? escape(copy.signInToEmployer.replace('{employer}', () => model.branding?.name ?? brand.name)) : copy.signInHeading}</h1>${signInWelcome(model.branding)}<p>${model.passwordRecovery ? recoveryDescription : model.passkeyStepUp ? 'This app requires a passkey to continue.' : model.passkeyOnly ? copy.countryIntro : brand.signInDescription ? escape(brand.signInDescription) : copy.signInIntro.replace('{host}', () => `<bdi>${escape(hostLabel(model.issuer))}</bdi>`)}</p>${notice}<div class="notice-list"><div class="notice-panel" data-auth-status data-kind="info" role="status" aria-live="polite"></div></div>${model.passwordRecovery ? recoveryContent : `${passkeyOnly ? '' : providerContent + otherMethods + passwordForm}<button class="secondary-button" type="button" data-passkey-authenticate${model.passkeyOnly ? ' data-country-passkey' : model.passkeyStepUp ? ' data-desktop-step-up' : ''} data-return-to="${escape(returnTo)}">${copy.passkey}</button>${support}<p class="signin-host"><a href="${model.passkeyStepUp ? '/app' : '/privacy'}">${model.passkeyStepUp ? 'Back to Auth' : copy.privacy}</a></p>`}</section></main></body></html>`
}
