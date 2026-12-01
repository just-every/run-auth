import type { AuthProvider, SignInPageModel } from '../model.js'
import { csrfField, escape, hostLabel, localReturnTo, noticeBox } from '../helpers.js'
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
  const language = model.language ?? 'en'
  const copy = displayCopy(language)
  const notice = (model.notice || model.reproof === '1') ? noticeBox(model.notice || copy.reproof) : ''
  const preserved = Object.entries({ returnTo: model.returnTo === undefined ? undefined : returnTo, reproof: model.reproof, stepup: model.stepup })
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([key, value]) => `<input type="hidden" name="${key}" value="${escape(value)}">`).join('')
  const selector = `<form class="signin-language" method="get" action="/signin">${preserved}<label for="signin-language">${copy.language}</label><div class="language-controls">${languageSelect('signin-language', language)}<button class="secondary-button" type="submit">${copy.applyLanguage}</button></div></form>`
  const providers = (model.providers ?? []).flatMap(provider => {
    if (provider.visible !== true) return []
    const action = providerAction(provider)
    return action ? [{ provider, action }] : []
  })
  const providerForms = providers.map(({ provider, action }) => `<form class="provider-form" method="post" action="${escape(action)}"><input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}<button class="secondary-button" type="submit">${escape(copy.provider.replace('{provider}', () => provider.label))}</button></form>`).join('')
  const providerContent = providerForms ? `<div class="provider-list" role="group" aria-label="${copy.providers}">${providerForms}</div><div class="signin-divider"><span>${copy.or}</span></div>` : ''
  const otherMethods = `<form method="post" action="/auth/identity/email/request" data-auth-action data-email-request><input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}<label for="signin-email">${copy.email}</label><input dir="ltr" id="signin-email" type="email" name="email" autocomplete="email" maxlength="254" required><button class="primary-button" type="submit">${copy.sendLink}</button></form><details><summary>${copy.useTemporaryPass}</summary><form method="post" action="/auth/identity/temporary-pass" data-auth-action data-redirect="/app/methods"><label for="temporary-pass">${copy.temporaryPass}</label><input dir="ltr" id="temporary-pass" name="pass" type="password" autocomplete="off" required><button class="secondary-button">${copy.continueEnrollment}</button></form></details><div class="signin-divider"><span>${copy.or}</span></div>`
  const passwordForm = model.passwordEnabled ? `<details><summary>Use a password</summary>
    <form method="post" action="/auth/identity/password" data-auth-action data-password-signin>
      <input type="hidden" name="returnTo" value="${escape(returnTo)}">${csrfField(model.csrf)}
      <label for="password-email">Work email address</label><input id="password-email" type="email" dir="ltr" name="email" autocomplete="username" maxlength="254" required>
      <label for="signin-password">Password</label><input id="signin-password" name="password" type="password" dir="ltr" autocomplete="current-password" maxlength="1024" required>
      <button class="secondary-button" type="submit">Sign in with password</button>
    </form>
  </details>` : ''
  return `<!doctype html><html ${languageAttributes(language)}><head>${documentHead(model.branding ? copy.brandedSignIn.replace('{employer}', () => model.branding!.name) : copy.signIn)}</head><body><main class="app-signin"><img class="signin-door" src="/brand/door.webp" alt="" width="620" height="910"><section class="signin-card" aria-labelledby="signin-title"${language === 'en' ? '' : ` data-signin-copy="${clientCopy(language, signInClientCopy)}"`}>${brandLockup('div', copy.brand)}${selector}<h1 id="signin-title">${model.passkeyOnly ? copy.countryHeading : model.branding ? escape(copy.signInToEmployer.replace('{employer}', () => model.branding!.name)) : copy.signInHeading}</h1>${signInWelcome(model.branding)}<p>${model.passkeyOnly ? copy.countryIntro : copy.signInIntro.replace('{host}', () => `<bdi>${escape(hostLabel(model.issuer))}</bdi>`)}</p>${notice}<div class="notice-list"><div class="notice-panel" data-auth-status data-kind="info" role="status" aria-live="polite"></div></div>${model.passkeyOnly ? '' : providerContent + otherMethods + passwordForm}<button class="secondary-button" type="button" data-passkey-authenticate${model.passkeyOnly ? ' data-country-passkey' : ''} data-return-to="${escape(returnTo)}">${copy.passkey}</button><p class="signin-host"><a href="/privacy">${copy.privacy}</a></p></section></main></body></html>`
}
