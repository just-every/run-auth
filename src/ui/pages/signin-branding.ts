import type { AuthPageModel } from '../model.js'
import { csrfField, escape } from '../helpers.js'
import { signInHeading, signInWelcome } from './signin.js'

export function signInBrandingPanel(model: AuthPageModel): string {
  if (!model.isAdmin || !model.signInBranding) return ''
  const { revision, draft, published, canRollback } = model.signInBranding
  const fields = `${csrfField(model.csrf)}<input type="hidden" name="revision" value="${escape(revision)}">`
  const copy = draft ?? published
  return `<section class="panel stacked" aria-labelledby="signin-branding-heading">
    <div class="panel-header"><div><h2 id="signin-branding-heading">Sign-in branding</h2><p>Set the employer name and welcome message on this employer’s signed-out page.</p></div></div>
    <p>Currently shown: <strong class="signin-branding-heading">${escape(signInHeading(published))}</strong></p>
    ${model.localEmailConfirmed ? '' : '<p><a href="#email-confirmation">Confirm your email</a> to preview, publish or roll back changes.</p>'}
    <form class="stacked" method="post" action="/api/auth/signin-branding/preview" data-auth-action data-reload="true">
      ${fields}
      <div class="field"><label for="branding-name">Employer name</label><input id="branding-name" name="name" value="${escape(copy?.name)}" maxlength="100" required></div>
      <div class="field"><label for="branding-welcome">Welcome message (optional)</label><textarea id="branding-welcome" name="welcome" rows="3" maxlength="500">${escape(copy?.welcome)}</textarea></div>
      <div class="button-row"><button class="secondary-button" type="submit">Preview changes</button></div>
    </form>
    ${draft ? `<section class="panel stacked" aria-labelledby="branding-preview-heading">
      <h3 id="branding-preview-heading">Private preview</h3>
      <p>Only administrators of this employer can see this preview.</p>
      <strong class="signin-branding-heading">${escape(signInHeading(draft))}</strong>
      ${signInWelcome(draft)}
      <form method="post" action="/api/auth/signin-branding/publish" data-auth-action data-reload="true">
        ${fields}<button class="primary-button" type="submit">Publish preview</button>
      </form>
    </section>` : ''}
    ${canRollback ? `<form method="post" action="/api/auth/signin-branding/rollback" data-auth-action data-reload="true" data-confirm="Restore the previous sign-in branding?">
      ${fields}<button class="secondary-button" type="submit">Roll back branding</button>
    </form>` : ''}
  </section>`
}
