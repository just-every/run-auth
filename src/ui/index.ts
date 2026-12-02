import { renderRolesPage } from './pages/roles.js'
import { renderPermissionsPage } from './pages/permissions.js'
import { renderErasurePage } from './pages/erasure.js'
import { renderOrganizationsPage } from './pages/organizations.js'
import type { AuthPage, AuthPageModel, SignInPageModel } from './model.js'
import { pageAvailable, pageCopy, renderShell, unavailablePage } from './shell.js'
import { renderPeoplePage } from './pages/people.js'
import { renderMoveInPage } from './pages/move-in.js'
import { renderAgentsPage } from './pages/agents.js'
import { renderAppsPage } from './pages/apps.js'
import { renderMethodsPage } from './pages/methods.js'
import { renderActivityPage } from './pages/activity.js'
import { renderAccountPage } from './pages/account.js'
import { renderSignInPage } from './pages/signin.js'
import { renderSshPage } from './pages/ssh.js'

export { renderSignInPage }
export type { AuthPage, AuthPageModel, SignInPageModel } from './model.js'

const pageRenderers: Record<AuthPage, (model: AuthPageModel) => string> = {
  people: renderPeoplePage,
  'move-in': renderMoveInPage,
  agents: renderAgentsPage,
  apps: renderAppsPage,
  methods: renderMethodsPage,
  activity: renderActivityPage,
  account: renderAccountPage,
  organizations: renderOrganizationsPage,
  roles: renderRolesPage,
  permissions: renderPermissionsPage,
  erasure: renderErasurePage,
  ssh: renderSshPage,
}

export function renderAuthPage(model: AuthPageModel): string {
  const user = model.user ?? model.me ?? null
  if (!user) return renderSignInPage({
    issuer: model.issuer,
    organizationId: model.organizations?.current.id,
    returnTo: model.returnTo,
    notice: typeof model.notice === 'string' ? model.notice : undefined,
    csrf: model.csrf,
  })
  const page = Object.hasOwn(pageCopy, model.page) ? model.page as AuthPage : 'account'
  return renderShell(model, page, pageAvailable(model, page) ? pageRenderers[page](model) : unavailablePage(model, page))
}

// An address inside the app that nothing answers: the app frame, and the way back.
export const renderNotFoundPage = (model: AuthPageModel): string => renderShell(model, 'not-found', '<a class="primary-button" href="/app">Back to My account</a>')
