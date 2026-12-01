import { csrfField, emptyState, escape, timeElement } from '../helpers.js'

export interface AccessRequest {
  id: string
  app_id: string
  person_id: string
  app_name: string
  requester_name?:string
  requester_email?:string
  role: string | null
  purpose: string
  duration_ms: number
  next_decider_id: string | null
  next_decider_name: string | null
  approval_stage: 'manager' | 'app' | null
  manager_approval_name: string | null
  manager_approved_at: number | null
  manager_approval_reason: string | null
  state: string
  expires_at: number | null
  reason: string | null
  decided_by?: string | null
  decided_at?: number | null
}
export interface AccessRequestsModel {
  requests: AccessRequest[]
  policies: Array<{ app_id: string; max_duration_ms: number; name: string; require_manager: number; decider_id?: string }>
  canManage: boolean
  meId: string
  people?: Array<{ id: string; name?: string | null; email?: string; status?: string }>
  adminApps?: Array<{ id: string; name: string }>
}

const stateLabels: Record<string, string> = {
  pending: 'Pending decision', approved: 'Approved temporary access', denied: 'Denied',
  cancelled: 'Cancelled by requester', revocation_pending: 'Revocation pending', expired_verified: 'Expired · Provider removal verified',
}

export function requestsPanel(model: { requests?: AccessRequestsModel; csrf?: string }): string {
  const data = model.requests
  if (!data) return ''
  const person = (id: string): string => {
    if (id === data.meId) return 'You'
    const found = data.people?.find(item => item.id === id)
    return found ? `${found.name || found.email || found.id}${found.name && found.email ? ` · ${found.email}` : ''}` : id
  }
  const firstLimit = data.policies.length ? Math.floor(data.policies[0].max_duration_ms / 60000) : 1
  const create = data.policies.length ? `<form class="directory-form" method="post" action="/api/auth/decisions/options" data-access-form="request-create">${csrfField(model.csrf)}<div class="directory-fields"><label class="field">App<select name="appId" required>${data.policies.map(policy => `<option value="${escape(policy.app_id)}" data-max-duration-minutes="${Math.floor(policy.max_duration_ms / 60000)}">${escape(policy.name)} · Up to ${Math.floor(policy.max_duration_ms / 60000)} minutes</option>`).join('')}</select></label><label class="field">App role, if needed<input name="role" maxlength="80"></label><label class="field">Purpose<input name="purpose" required maxlength="500"></label><label class="field">Duration in minutes<input name="durationMinutes" type="number" min="1" max="${firstLimit}" value="${Math.min(60, firstLimit)}" step="1" required></label></div><button class="primary-button" type="submit">Request temporary access with passkey</button><p data-access-result role="status"></p></form>` : emptyState('No apps accept temporary access requests yet.')
  const policies = new Map(data.policies.map(policy => [policy.app_id, policy]))
  const initialPolicy = policies.get(data.adminApps?.[0]?.id ?? '')
  const appOptions = data.adminApps?.map(app => {
    const saved = policies.get(app.id)
    return `<option value="${escape(app.id)}" data-decider-id="${escape(saved?.decider_id ?? '')}" data-max-duration-minutes="${Math.floor((saved?.max_duration_ms ?? 3600000) / 60000)}" data-require-manager="${Boolean(saved?.require_manager)}">${escape(app.name)}</option>`
  }).join('')
  const approverOptions = data.people?.filter(item => item.status === 'active').map(item => `<option value="${escape(item.id)}"${initialPolicy?.decider_id === item.id ? ' selected' : ''}>${escape(item.name || item.email || item.id)}${item.name && item.email ? ` · ${escape(item.email)}` : ''}</option>`).join('')
  const policy = data.canManage && appOptions && approverOptions ? `<section class="panel stacked" data-access-request-policy><h2>Temporary access policy</h2><p>Choose an app approver and set the longest permitted access period. Changing the policy makes older pending requests stale.</p><form class="directory-form" method="post" action="/api/auth/requests/policy" data-access-form="request-policy">${csrfField(model.csrf)}<div class="directory-fields"><label class="field">App<select name="appId" required>${appOptions}</select></label><label class="field">App approver<select name="deciderId" required><option value="">Select an approver</option>${approverOptions}</select></label><label class="field">Maximum duration in minutes<input name="maxDurationMinutes" type="number" min="1" max="43200" value="${Math.floor((initialPolicy?.max_duration_ms ?? 3600000) / 60000)}" step="1" required></label></div><label class="checkbox-field"><input name="requireManager" type="checkbox"${initialPolicy?.require_manager ? ' checked' : ''}> Require the requester’s manager to approve first</label><button class="secondary-button" type="submit">Save request policy</button><p data-access-result role="status"></p></form></section>` : ''
  const rows = data.requests.map(request => {
    const decision = request.next_decider_id === data.meId && request.person_id !== data.meId ? `<form class="directory-form" method="post" action="/api/auth/decisions/options" data-access-decision="request">${csrfField(model.csrf)}<input type="hidden" name="targetId" value="${escape(request.id)}"><label class="field">Decision reason<input name="reason" required maxlength="500"></label><div class="button-row"><button class="primary-button" type="submit" name="operation" value="approve">Approve request with passkey</button><button class="danger-button" type="submit" name="operation" value="deny">Deny request with passkey</button></div><p data-access-result role="status"></p></form>` : ''
    const cancel = request.state === 'pending' && request.person_id === data.meId ? `<form method="post" action="/api/auth/requests/cancel" data-access-form="request-cancel">${csrfField(model.csrf)}<input type="hidden" name="id" value="${escape(request.id)}"><button class="quiet-button" type="submit">Cancel request</button><p data-access-result role="status"></p></form>` : ''
    const nextName = request.next_decider_id === data.meId ? 'You' : request.next_decider_name
    const nextRole = request.approval_stage === 'manager' ? 'Manager' : 'App approver'
    const next = request.next_decider_id ? `<p data-request-next>Next approval · ${nextRole} · ${escape(nextName ?? 'Unavailable')}</p>` :
      request.state === 'pending' ? '<p data-request-next>The approval policy or manager changed. The requester can cancel and submit a new request.</p>' : ''
    const managerApproval = request.manager_approved_at ? `<p>Manager approval recorded${request.manager_approval_name ? ` by ${escape(request.manager_approval_name)}` : ''} · ${timeElement(request.manager_approved_at)}</p>${request.manager_approval_reason ? `<p class="issuer-host">Manager’s reason: ${escape(request.manager_approval_reason)}</p>` : ''}` : ''
    return `<div class="data-row issuer-host" data-access-request="${escape(request.id)}"><div><h3 class="issuer-host">${escape(request.app_name)}${request.role ? ` · ${escape(request.role)}` : ''}</h3><p class="issuer-host">${escape(request.purpose)}</p><p>Requester: ${escape(request.person_id===data.meId?'You':request.requester_name||request.requester_email||'Requester')}</p><p>Requested duration: ${request.duration_ms / 60000} minutes · <strong data-request-state>${escape(stateLabels[request.state] ?? request.state.replace(/_/g, ' '))}</strong></p>${managerApproval}${next}${request.expires_at ? `<p>Access expires ${timeElement(request.expires_at)}</p>` : ''}${request.decided_by ? `<p>Decided by ${escape(person(request.decided_by))}${request.decided_at ? ` · ${timeElement(request.decided_at)}` : ''}</p>` : ''}${request.reason ? `<p class="issuer-host">Reason: ${escape(request.reason)}</p>` : ''}${request.state === 'revocation_pending' ? '<p class="data-meta">Remote removal is unfinished. Expiry is not verified complete.</p>' : ''}${decision}${cancel}</div></div>`
  }).join('')
  return `<section class="panel stacked" data-access-request-create id="request-app-access"><h2>Request temporary app access</h2><p>Give a purpose and duration. Some apps require your manager’s approval before the app approver can act. Each approver confirms the request with a passkey.</p>${create}</section>${policy}<section class="panel stacked" data-access-requests><h2>Temporary access requests</h2>${rows ? `<div class="data-list">${rows}</div>` : emptyState('No temporary access requests.')}</section><script src="/auth-assets/decisions-ui.js" defer></script>`
}
