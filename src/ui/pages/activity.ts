import { requestsPanel } from './access-requests.js'
import { retentionPanel } from './retention.js'
import { decisionsPanel } from './access-decisions.js'
import { reviewsPanel } from './access-reviews.js'
import { followupPanel } from './followup.js'
import type { AuthActivity, AuthPageModel, AuthSignInInvestigation } from '../model.js'
import { asArray, escape, timeElement } from '../helpers.js'

const activityName = (event: string): string => event.replace(/[_.-]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/\b\w/g, char => char.toUpperCase())
const parsed = (detail?: string | null): Record<string, unknown> => {
  if (!detail) return {}
  try { const value = JSON.parse(detail); return value && typeof value === 'object' ? value : {} } catch { return {} }
}
// What was recorded with an entry: who a move-in undo removed and kept, or which
// key filed a proposal, its target and the result.
const detailText = (detail?: string | null): string => {
  const item = (entry: unknown): string => typeof entry === 'string' ? entry
    : entry && typeof entry === 'object' && 'email' in entry ? `${String((entry as { email: unknown }).email)} (${asArray((entry as { reasons?: string[] }).reasons).map(reason => reason.replace(/_/g, ' ')).join(', ')})` : ''
  return Object.entries(parsed(detail)).filter(([, value]) => typeof value === 'string' ? value : Array.isArray(value) && value.length)
    .map(([key, value]) => `${activityName(key)}: ${Array.isArray(value) ? value.map(item).join(', ') : String(value).replace(/_/g, ' ')}`).join('. ')
}
const actor = (event: AuthActivity): string => event.service_name ? `Service app ${event.service_name}${event.service_owner_email ? ` · Accountable: ${event.service_owner_email}` : ''}` : event.actor_email ?? event.actorEmail
  ?? event.actor_id ?? (typeof parsed(event.detail).key === 'string' ? `Agent key ${parsed(event.detail).key}` : 'Actor unavailable')

const denialReasons = new Map([
  ['redirect_uri_mismatch', 'The callback URL did not match a registered URL.'],
  ['no_effective_assignment', 'The person had no effective assignment to this app.'],
  ['fresh_sign_in_required', 'The request required a fresh sign-in.'],
  ['start_time_or_work_proof_required', 'The person needed to reach their start time or confirm their work sign-in.'],
  ['factor_step_up_required', 'The app required a recent approved sign-in factor.'],
  ['sign_in_authority_changed', 'Sign-in authority expired or changed before Auth could issue credentials.'],
])
function activityDetails(event: AuthActivity, investigating: boolean): string {
  const reason = denialReasons.get(event.denialReason ?? '')
  const detail = reason ?? detailText(event.detail)
  const person = event.actor_id, app = event.subject_id
  const link = reason && !investigating && person && app && event.id && !person.startsWith('erased:') && !app.startsWith('erased:')
    ? ` <a href="/app/activity?${escape(new URLSearchParams({person, app, denial: String(event.id)}).toString())}#sign-in-investigation">Investigate sign-in</a>` : ''
  return detail ? `<span class="activity-subject" data-activity-detail>${escape(detail)}${link}</span>` : ''
}
const activityRows = (events: AuthActivity[], investigating: boolean): string => events.length
  ? events.map(event => `<tr class="activity-row"><td><span class="activity-event">${escape(activityName(event.event))}</span>${event.subject_id ? `<span class="activity-subject">Target: ${escape(event.subject_id)}</span>` : ''}${event.eventId ? `<span class="activity-subject">${escape(event.eventId)}</span>` : ''}${activityDetails(event, investigating)}</td><td><span class="mobile-label">Actor</span>${escape(actor(event))}</td><td><span class="mobile-label">Time</span>${timeElement(event.created_at ?? event.createdAt)}</td></tr>`).join('')
  : '<tr><td colspan="3">No activity has been recorded.</td></tr>'

function investigationPanel({assignment, scim}: AuthSignInInvestigation): string {
  const access = assignment
    ? `${assignment.source === 'direct' ? 'Direct assignment' : 'Group assignment'}${assignment.role ? ` · ${escape(assignment.role)}` : ''}`
    : 'No effective assignment'
  const outcome = scim ? `${escape(activityName(scim.state))}${scim.operation && scim.operation !== 'none' ? ` · ${escape(activityName(scim.operation))}` : ''}${scim.httpStatus && scim.httpStatus >= 400 ? ` · HTTP ${scim.httpStatus}` : ''}` : 'No provisioning outcome recorded'
  const times = scim ? `<p class="data-meta">Queued ${timeElement(scim.eventAt)}${scim.dispatchedAt != null ? ` · Sent ${timeElement(scim.dispatchedAt)}` : ''}${scim.verifiedAt != null ? ` · Verified ${timeElement(scim.verifiedAt)}` : ''}</p>` : ''
  return `<section class="panel" id="sign-in-investigation" aria-labelledby="sign-in-investigation-title"><h2 id="sign-in-investigation-title">Sign-in investigation</h2><dl><dt>Current app access</dt><dd>${access}</dd><dt>Latest SCIM outcome</dt><dd>${outcome}</dd></dl>${times}</section>`
}

export function renderActivityPage(model: AuthPageModel): string {
  const events = asArray<AuthActivity>(model.activity)
  const history = model.activityPage
  const filters = history?.filters
  const retained = model.activityError?.filters
  const field = (key: string, fallback: string): string => retained?.[key] ?? fallback
  const date = (value: number | undefined): string => value && value < 8640000000000000 ? new Date(value).toISOString().slice(0, 16) : ''
  const dateField = (key: string, fallback: number | undefined): string => { const raw = retained?.[key]; return raw === undefined ? date(fallback) : /^\d+$/.test(raw) ? date(Number(raw)) : raw }
  const query = new URLSearchParams({from: String(filters?.from ?? 0), to: String(filters?.to ?? 8640000000000000), person: filters?.person ?? '', app: filters?.app ?? '', event: filters?.event ?? '', limit: String(history?.limit ?? 50)})
  if (filters?.denial) query.set('denial', String(filters.denial))
  if (history?.nextCursor) query.set('cursor', history.nextCursor)
  const controls = `<form method="get" action="/app/activity" class="panel directory-form" aria-label="Filter activity"><div class="field-grid"><label class="field">From (UTC)<input type="datetime-local" name="from" value="${escape(dateField('from', filters?.from))}"></label><label class="field">Until (UTC)<input type="datetime-local" name="to" value="${escape(dateField('to', filters?.to))}"></label><label class="field">Person reference<input name="person" maxlength="200" value="${escape(field('person', filters?.person ?? ''))}"></label><label class="field">App reference<input name="app" maxlength="200" value="${escape(field('app', filters?.app ?? ''))}"></label><label class="field">Event type<input name="event" maxlength="100" value="${escape(field('event', filters?.event ?? ''))}" placeholder="email_confirmed"></label></div><div class="button-row"><button type="submit" class="quiet-button">Filter activity</button><a class="quiet-button" href="/app/activity">Newest events</a></div></form>`
  const error = model.activityError ? `<p class="notice" role="alert">${model.activityError.message === 'audit_cursor_expired' ? 'This activity snapshot expired. Start with newest events or apply your filters again.' : model.activityError.message === 'audit_cursor_authority_changed' ? 'This activity snapshot no longer matches your request or authority. Apply your filters again.' : 'Check the activity filters or start a new query. Dates use UTC, and event types use letters, numbers, dots, dashes or underscores.'}</p>` : ''
  return `${error}<a class="quiet-button" href="#activity-history">Skip to activity history</a>${controls}${retentionPanel(model)}${decisionsPanel(model)}${requestsPanel(model)}${reviewsPanel(model)}${followupPanel(model)}${history?.investigation ? investigationPanel(history.investigation) : ''}<section class="table-panel activity-table" aria-label="Activity"><div class="table-scroll" id="activity-history" tabindex="0" role="region" aria-label="Activity table"><table><thead><tr><th scope="col">Event</th><th scope="col">Actor</th><th scope="col">Time</th></tr></thead><tbody>${activityRows(events, Boolean(history?.investigation))}</tbody></table></div><footer class="table-footer"><span>${events.length} of ${history?.total ?? events.length} events${history ? ` · Snapshot ${timeElement(history.asOf)}` : ''}</span>${history?.nextCursor ? `<a class="quiet-button" href="/app/activity?${escape(query.toString())}#activity-history">Older events</a>` : ''}</footer></section>`
}
