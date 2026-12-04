import { organizationDatabase } from './auth/tenancy/storage.mjs'
import { organizationRequest, organizationResponse } from './auth/tenancy/context.mjs'
import { firstRunResponse } from './base/setup'
import { fontDocumentResponse } from './base/font-response'
import { createOperatorAuth, createAuthHandler, devGate, devNotFound, type AuthConfig } from './modules/operator-auth/index.mjs'
import { operatorMail } from './mail.server.mjs'
import { createD1DevelopmentOutbox, createDevelopmentOutboxHandler } from './modules/mail/src/development/index.mjs'
import { createAuthRuntime, type AuthRuntimeOptions } from './auth/index.mjs'
import { renderAuthPage, renderNotFoundPage, renderSignInPage, type AuthPage } from './ui/index'
import { brandingFor, brandingStylesheetPath, authBrandingStylesheetPath } from './auth/branding.mjs'
import { pageAvailable } from './ui/shell'
import { escape, localReturnTo } from './ui/helpers'
import { isDisplayLanguage, previewLanguageCookie, type DisplayLanguage } from './auth/display-language.mjs'
import { displayCopy } from './ui/display-language'
import { session } from './auth/core.mjs'
import { FRAME_SOURCES, framedPage } from './auth/page-frame.mjs'
import { mailOffOwnerSignIn, OWNER_SIGNIN_PATH } from './owner-signin.server'
import { installationSignIn } from './first-run'

const branding = brandingFor()
const theme = { href: '/rer-theme.css', productName: branding.name, accentColor: branding.primaryColor }
export interface Bindings {
 ASSETS?: Fetcher
 RER_DEPLOY_SOURCE?: string
 RER_DEPLOY_FINGERPRINT?: string
 RER_VERSION?: { id: string }
 AUTH_ORGANIZATION_ID?: string
 DB: D1Database
 AUTH_ORIGIN: string
 AUTH_LOCAL?: string
 RER_DEV_ORIGIN?: string
 RER_DEV_KEY?: string
 RER_DEV_IDENTITY?: string
 RER_BUSINESS_TRUST?: string
 RER_INSTALLATION_ID?: string
 // Set only by rer's hosted demo front.
 RER_DEMO?: string
 RER_MANAGEMENT_ORIGIN?: string
 OWNER_EMAIL: string
 AUTH_UPSTREAM_PROVIDERS?: string
 AUTH_DESKTOP_SSO?: string
 // RER Managed: public keys (JSON object kid -> JWK) whose signed link approvals this install accepts.
 RER_LINK_APPROVAL_KEYS?: string
 RER_OWNER_CLAIM_ISSUER?: string
 RER_OWNER_CLAIM_INSTALLATION_ID?: string
 RER_OWNER_CLAIM_APP_ORIGIN?: string
 RER_OWNER_CLAIM_PUBLIC_KEYS?: string
 AUTH_AGENT_MODEL_WORKSPACE?: string
 AUTH_AGENT_MODEL_KEY?: string
 AUTH_NOTIFICATION_SLACK_WEBHOOK?: string
 AUTH_ENCRYPTION_KEY: string
 SESSION_SECRET: string
 SETUP_TOKEN?: string
 MAIL_PROVIDER?: 'none' | 'development' | 'rer' | 'resend' | 'sendgrid' | 'cloudflare'
 MAIL_SENDGRID_WEBHOOK_KEY?: string
 MAIL_FROM?: string
 MAIL_RELAY_URL?: string
 MAIL_API_KEY?: string
 MAIL_ACCOUNT_ID?: string
}
export const runtimeBindings = (env: Bindings): Bindings => env.RER_DEV_ORIGIN && env.AUTH_LOCAL === 'true' ? { ...env, AUTH_ORIGIN: env.RER_DEV_ORIGIN } : env
export const authConfig = (env: Bindings): AuthConfig => {
 const brand = brandingFor(env.AUTH_ORGANIZATION_ID)
 return ({ origin: env.AUTH_ORIGIN, local: env.AUTH_LOCAL === 'true', OWNER_EMAIL: env.OWNER_EMAIL, SESSION_SECRET: env.SESSION_SECRET, SETUP_TOKEN: env.SETUP_TOKEN, MAIL_FROM: env.MAIL_FROM, branding: { productName: brand.name, accentColor: brand.primaryColor, signInPath: '/signin', theme: theme.href } })
}
export function operatorAuth(env: Bindings) {
 return createOperatorAuth({ db: env.DB, config: authConfig(env), mailSender: operatorMail(env), clientIp: request => request.headers.get('CF-Connecting-IP') ?? '' })
}
export function identityAuth(original: Bindings, allowDevSession?: AuthRuntimeOptions['allowDevSession'], waitUntil?: (work: Promise<unknown>) => void) {
 const env = runtimeBindings(original)
 return createAuthRuntime({ mailProvider: env.MAIL_PROVIDER, mailEventInstallationId: env.RER_INSTALLATION_ID, sendgridWebhookKey: env.MAIL_SENDGRID_WEBHOOK_KEY, notificationSlackWebhook: env.AUTH_NOTIFICATION_SLACK_WEBHOOK, agentModelKey: env.AUTH_AGENT_MODEL_KEY, agentModelWorkspace: env.AUTH_AGENT_MODEL_WORKSPACE, organizationId: env.AUTH_ORGANIZATION_ID, db: env.DB, origin: env.AUTH_ORIGIN, secret: env.AUTH_ENCRYPTION_KEY, local: env.AUTH_LOCAL === 'true', allowDevSession, waitUntil, rerTrustKeys: env.RER_LINK_APPROVAL_KEYS, desktopSso: env.AUTH_DESKTOP_SSO, upstreamProviders: env.AUTH_UPSTREAM_PROVIDERS ? JSON.parse(env.AUTH_UPSTREAM_PROVIDERS) : undefined, mail: async (message, store) => {
  const sender = operatorMail({ ...env, DB: store?.db ?? env.DB })
  if (!sender || !env.MAIL_FROM) throw new Error('Auth mail is not configured')
  return sender.send({ ...message, deliveryId: message.deliveryId, from: env.MAIL_FROM, to: [message.to], headers: {} })
 } })
}
const privateHeaders = { 'cache-control': 'no-store', 'referrer-policy': 'strict-origin', 'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex, nofollow' }
const redirect = (location: string) => new Response(null, { status: 303, headers: { ...privateHeaders, location } })
const html = (body: string, method: string, authorizationOrigins: string[] = []) => new Response(method === 'HEAD' ? null : body, { headers: { ...privateHeaders, 'content-type': 'text/html; charset=utf-8', 'content-security-policy': `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self' ${authorizationOrigins.map(origin => new URL(origin).origin).join(' ')}; base-uri 'none'; frame-ancestors 'none'` } })
// An open session never meets a sign-in prompt: / and /signin send it into the app.
export async function openSessionResponse(request: Request, original: Bindings, execution: ExecutionContext, allowDevSession?: AuthRuntimeOptions['allowDevSession']): Promise<Response | null> {
 if (!['GET', 'HEAD'].includes(request.method) || !request.headers.has('cookie')) return null
 const env = runtimeBindings(original)
 if (!await session(identityAuth(env, allowDevSession, work => execution.waitUntil(work)).context, request)) return null
 return redirect('/app')
}
// Auth's card for a short document (a missing address, the privacy note): a title, one line and the way back.
const cardDocument = (title: string, line: string, action: { href: string; label: string }, status: number, method: string, language?: DisplayLanguage, organizationId?: string) => {
 const brand = brandingFor(organizationId)
 return new Response(method === 'HEAD' ? null : framedPage(`${title} — ${escape(brand.name)}`, `<h1>${title}</h1><p>${line}</p><a class="primary-button signin-action" href="${action.href}">${escape(action.label)}</a>`, language, brand), { status, headers: { ...privateHeaders, 'content-type': 'text/html; charset=utf-8', 'content-security-policy': `default-src 'none'; ${FRAME_SOURCES}; form-action 'none'; frame-ancestors 'none'; base-uri 'none'` } })
}
// An address outside the app that nothing answers.
export const notFoundDocument = (request: Request, response: Response): Response =>
 response.status === 404 && ['GET', 'HEAD'].includes(request.method) && response.headers.get('content-type')?.includes('text/html')
  ? cardDocument('Page not found', 'There is nothing at this address.', { href: '/', label: `Back to ${brandingFor().name}` }, 404, request.method)
  : response
const pages = new Set<AuthPage>(['people', 'move-in', 'agents', 'apps', 'methods', 'activity', 'account', 'organizations', 'roles', 'permissions', 'erasure', 'ssh'])

export async function authResponse(request: Request, original: Bindings, execution: ExecutionContext, allowDevSession?: AuthRuntimeOptions['allowDevSession']): Promise<Response | null> {
 const selected = organizationRequest(request)
 if (selected.id !== 'root') {
  // Each employer is addressed by one prefix. A second prefix must not
  // replace the employer already selected for this request.
  if (original.AUTH_ORGANIZATION_ID) return devNotFound()
  if (new URL(request.url).origin !== runtimeBindings(original).AUTH_ORIGIN) return new Response(null, { status: 403, headers: privateHeaders })
  if (new URL(selected.request.url).pathname === OWNER_SIGNIN_PATH) return devNotFound()
  if (!await organizationDatabase(original.DB, selected.id)) return devNotFound()
  if (['/auth/bootstrap', '/auth/session', '/auth/signout'].includes(new URL(selected.request.url).pathname)) return devNotFound()
  const response = await authResponse(selected.request, { ...original, AUTH_ORGANIZATION_ID: selected.id }, execution, allowDevSession)
  return response ? organizationResponse({ basePath: selected.basePath }, response) : devNotFound()
 }
 const env = runtimeBindings(original), url = new URL(request.url), path = url.pathname
 if (path === '/__dev/outbox' || path === '/__dev/key') {
  const gate = env.MAIL_PROVIDER === 'development' ? devGate({ key: env.RER_DEV_KEY, origin: env.AUTH_ORIGIN, local: env.AUTH_LOCAL === 'true' }) : null
  if (!gate) return devNotFound()
  if (path === '/__dev/key') return await gate.exchange(request) ?? devNotFound()
  if (!await gate.admits(request)) return devNotFound()
  const selectedDb = env.AUTH_ORGANIZATION_ID ? (await organizationDatabase(env.DB, env.AUTH_ORGANIZATION_ID))?.db : env.DB
  if (!selectedDb) return devNotFound()
  const response = await createDevelopmentOutboxHandler({ local: true, origin: env.AUTH_ORIGIN, outbox: createD1DevelopmentOutbox({ db: selectedDb }) })(request)
  if (!response) return devNotFound()
  if (request.method !== 'GET' || !response.headers.get('content-type')?.includes('text/html')) return response
  const body = await response.text()
  return new Response(body.replace('<body>', '<body><p><a href="/signin?reproof=1&returnTo=%2Fsetup">Request an Auth sign-in link in this browser</a></p>'), { status: response.status, headers: response.headers })
 }
 // Base claims the owner, but never authorizes Auth administration or enrollment.
 if (['/auth/bootstrap', '/auth/session', '/auth/signout'].includes(path)) return fontDocumentResponse(await createAuthHandler(operatorAuth(env))(request))
 const ownsIdentity = path.startsWith('/auth/') || path.startsWith('/oidc/') || path.startsWith('/saml/') || path.startsWith('/api/auth/') || ['/.well-known/openid-configuration', '/.well-known/rer-provider', '/.well-known/rer-dependencies'].includes(path)
 const ownsPage = path === brandingStylesheetPath || path === authBrandingStylesheetPath || path === '/' || path === '/signin' || path === '/privacy' || path === '/setup' || path === '/app' || path.startsWith('/app/')
 if (!ownsIdentity && !ownsPage) return null
 if (url.origin !== env.AUTH_ORIGIN || (request.headers.has('host') && request.headers.get('host')?.toLowerCase() !== url.host.toLowerCase())) return new Response(null, { status: 403, headers: privateHeaders })
 if (path === brandingStylesheetPath || path === authBrandingStylesheetPath) {
  if (env.AUTH_ORGANIZATION_ID || path === authBrandingStylesheetPath && !brandingFor().styles) return devNotFound()
  if (!['GET', 'HEAD'].includes(request.method)) return new Response(null, { status: 405, headers: { ...privateHeaders, allow: 'GET, HEAD' } })
  return new Response(request.method === 'HEAD' ? null : brandingFor().styles, { headers: { ...privateHeaders, 'content-type': 'text/css; charset=utf-8' } })
 }
 if (path === OWNER_SIGNIN_PATH) return env.MAIL_PROVIDER === 'none' ? await mailOffOwnerSignIn(request, env, authConfig(env)) : devNotFound()
 const auth = identityAuth(env, allowDevSession, work => execution.waitUntil(work))
 if (ownsIdentity) return await auth.fetch(request) ?? devNotFound()
 if (!['GET', 'HEAD'].includes(request.method) && path !== '/setup') return new Response(null, { status: 405, headers: { ...privateHeaders, allow: 'GET, HEAD' } })
 if (path === '/privacy' || path === '/signin') {
  const { signedIn, language } = await auth.signInLanguage(request)
  if (path === '/privacy') {
   const copy = displayCopy(language)
   return cardDocument(copy.privacy, copy.privacyNote, { href: '/signin', label: copy.backToSignIn }, 200, request.method, language, env.AUTH_ORGANIZATION_ID)
  }
  const { searchParams } = url
  const returnTo = searchParams.get('returnTo') ?? undefined
  const reproof = searchParams.get('reproof') ?? undefined
  const stepup = searchParams.get('stepup') ?? undefined
  const reauthenticate = searchParams.get('reauth') === '1'
  const passwordRecoveryRequested = stepup === undefined && reproof === undefined && searchParams.get('password-recovery') === '1'
  const passwordEntry = await auth.passwordEntry(request, passwordRecoveryRequested)
  const passwordRecovery = passwordRecoveryRequested && passwordEntry.enabled
  // An existing session only sees the sign-in form for renewed proof or a passkey step-up.
  if (signedIn && !reauthenticate && !passwordRecovery && reproof === undefined && stepup === undefined) {
   return redirect(returnTo && returnTo !== '/setup' ? localReturnTo(returnTo) : '/app')
  }
  const requested = searchParams.get('lang')
  const selected = isDisplayLanguage(requested) ? requested : language
  const countryStepUp = stepup === 'country'
  const passkeyStepUp = stepup === 'passkey'
  const desktopUnavailable = searchParams.get('desktop') === 'unavailable'
  const desktopOrigin = !reproof && !stepup && !reauthenticate && !desktopUnavailable && !passwordRecovery ? auth.desktopConnectorOrigin() : null
  const notice = desktopUnavailable ? 'Company desktop sign-in could not be completed. Try another sign-in method.' : undefined
  const providers = countryStepUp || passkeyStepUp ? [] : (await auth.upstreamProviders()).filter(provider => provider.visible)
  const passwordEnabled = reproof === undefined && (stepup === undefined || stepup === '1' && passwordEntry.enabled) && await auth.passwordSignInEnabled()
  const installation = await installationSignIn(env)
  const response = html(renderSignInPage({ installation, issuer: env.AUTH_ORIGIN, organizationId: env.AUTH_ORGANIZATION_ID, returnTo: returnTo ?? (installation ? '/app' : undefined), reproof, stepup, reauthenticate, providers, notice, desktopSso: Boolean(desktopOrigin), passkeyStepUp, language: selected, passkeyOnly: countryStepUp, passwordEnabled, passwordRecovery, passwordRecoveryEnabled: passwordEntry.enabled, passwordEmailConfirmed: passwordEntry.emailConfirmed, branding: await auth.signInBranding(request) }), request.method, [...providers.flatMap(provider => provider.authorizationOrigins), ...(desktopOrigin ? [desktopOrigin] : [])])
  if (isDisplayLanguage(requested) && request.method === 'GET') response.headers.append('set-cookie', previewLanguageCookie(auth.context, requested))
  return response
 }
 // My account has one address.
 if (path === '/app/account' || path === '/app/') return redirect('/app' + url.search)
 const page = path === '/app' || path === '/' || path === '/setup' ? 'account' : path.slice('/app/'.length) as AuthPage
 const known = pages.has(page)
 const model = await auth.model(request, known ? page : 'account')
 if (page === 'methods' && model.user) model.providers = (await auth.upstreamProviders()).filter(provider => provider.visible)
 if (!env.AUTH_ORGANIZATION_ID && !model.user && path === '/setup' && request.method === 'POST') return firstRunResponse(request, env, { getSession: async () => null }, { theme })
 if (!known && !model.user) return cardDocument('Page not found', 'There is nothing at this address.', { href: '/', label: `Back to ${brandingFor(env.AUTH_ORGANIZATION_ID).name}` }, 404, request.method, undefined, env.AUTH_ORGANIZATION_ID)
 if (!model.user) return redirect(`/signin?returnTo=${encodeURIComponent(path === '/' ? '/setup' : path + url.search)}`)
 // The shared first-run form consumes Auth's real person, never a Base session.
 // It deliberately permits first email enrollment: administrative actions still
 // require a passkey independently in every Auth API handler.
 const accounts = { getSession: async () => ({ operator: { id: model.user.id, role: model.user.role, displayName: model.user.name, email: model.user.email } }) }
 const installation = await installationSignIn(env)
 if (installation && path === '/setup' && ['GET', 'HEAD'].includes(request.method)) return redirect('/app')
 const setup = env.AUTH_ORGANIZATION_ID || (installation && path !== '/setup') ? null : await firstRunResponse(request, env, accounts, { theme })
 if (setup) return setup
 model.installation = installation
 if (path === '/') return redirect('/app')
 const withStatus = (status: number | undefined, body: string) => { const response = html(body, request.method); return status ? new Response(response.body, { status, headers: response.headers }) : response }
 if (!known) return withStatus(404, renderNotFoundPage(model))
 if (!pageAvailable(model, page)) return withStatus(403, renderAuthPage(model))
 return withStatus(model.activityError?.status, renderAuthPage(model))
}
