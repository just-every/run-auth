import { directorySourcePanels } from './move-in-sources.js'
import { federationPanels } from './move-in-federation.js'
import type { AuthPageModel, MoveInBatch, MoveInRow, OktaMoveInPreview, OktaPreviewReference, OktaWorkforceReceipt } from '../model.js'
import { asArray, csrfField, emptyState, escape, timeElement } from '../helpers.js'
import { campaignPanels } from './move-in-campaigns.js'

const sources: Record<string, string> = { custom: 'Custom directory', google: 'Google Workspace', microsoft: 'Microsoft Entra', auth0: 'Auth0', okta: 'Okta', jumpcloud: 'JumpCloud', onelogin: 'OneLogin', sap: 'SAP Cloud Identity Services' }
const sourceName = (value?: string): string => sources[value ?? ''] ?? 'Unknown source'

const findings: Record<string, string> = {
  new: 'New person',
  owner_address: 'Owner’s own address: nothing changes',
  existing_person: 'Already a person: nothing changes',
  refused_domain: 'Email domain Auth refuses',
  invalid_email: 'No valid email address',
  duplicate_in_file: 'Same address appears more than once in this file',
  conflicting_source_id: 'Source ID has different email addresses in this file',
  existing_source_id: 'Source ID already admitted',
  duplicate_source_id: 'Same Okta user ID appears more than once in this file',
  disabled_at_source: 'Disabled at source',
  unconfirmed_source_status: 'Active status unconfirmed',
  formula_text: 'Name starts with a spreadsheet formula character',
}
const summaryOrder = ['new', 'existing_person', 'duplicate_in_file', 'duplicate_source_id', 'conflicting_source_id', 'existing_source_id', 'disabled_at_source', 'unconfirmed_source_status', 'refused_domain', 'owner_address', 'invalid_email']
const keptReasons: Record<string, string> = { signed_in: 'signed in', passkey: 'holds a passkey', app_grant: 'has an app grant', status_changed: 'status or role changed', later_activity: 'later activity', removed_elsewhere: 'already removed', changed_during_undo: 'changed during undo' }

const rowStatus = (row: MoveInRow): string => row.status === 'admitted'
  ? `<span class="status-pill invited" data-row-status="${row.invitedAt ? 'invited' : 'admitted'}">${row.invitedAt ? 'Invitation sent' : 'Admitted, not yet sent'}</span>`
  : row.status === 'undone' ? '<span class="status-pill suspended" data-row-status="undone">Removed by undo</span>' : ''

const findingText = (row: MoveInRow): string => {
  const list = row.reasons.length ? row.reasons : ['new']
  return list.map(reason => `<span class="finding finding-${escape(reason)}">${escape(findings[reason] ?? reason)}</span>`).join('')
}

const reviewRows = (rows: MoveInRow[], open: boolean): string => rows.map(row => {
  const email = row.email ?? ''
  const label = row.displayName || email || `Row ${row.idx + 1}`
  const choosable = open && row.status === 'staged' && row.admittable
  const select = row.status === 'staged'
    ? `<input type="checkbox" name="rows" value="${row.idx}" id="move-in-row-${row.idx}"${row.selected ? ' checked' : ''}${choosable ? '' : ' disabled'}><label class="visually-hidden" for="move-in-row-${row.idx}">Admit ${escape(label)}</label>`
    : ''
  return `<tr id="move-in-person-${row.idx}" class="move-in-row" data-move-in-row data-reasons="${escape(row.reasons.join(' '))}"><td class="move-in-select">${select}</td><td><strong class="person-name">${escape(label)}</strong><span class="move-in-meta"><span class="mobile-label">Source id</span>${escape(row.sourceId ?? 'None in this export')}</span></td><td><span class="mobile-label">Email</span><span class="email-text">${escape(email || 'Missing')}</span></td><td><span class="mobile-label">Context, not permissions</span>${row.groups.length ? escape(row.groups.join(', ')) : '<span class="muted">None</span>'}</td><td><span class="mobile-label">Finding</span><span class="finding-list">${row.status === 'staged' ? findingText(row) : rowStatus(row)}</span></td></tr>`
}).join('')

const oktaFindings: Record<string, string> = {
  ...findings,
  missing_user: 'User ID is missing from the export',
  missing_group: 'Group ID is missing from the export',
  missing_app: 'App ID is missing from the export',
  ambiguous_user: 'User ID appears more than once',
  ambiguous_group: 'Group ID appears more than once',
  ambiguous_app: 'App ID appears more than once',
  duplicate_assignment: 'Assignment appears more than once',
  inherited_assignment: 'Group-derived app access. Review the group assignment.',
  unknown_assignment_scope: 'App user scope is unknown. Check the source app.',
  source_managed_group: 'Group type needs manual review',
  unsupported_app: 'Unsupported app mode. Plan a replacement with the app owner.',
}
const assignmentLabels = { group_member: 'Group membership', app_user: 'App user', app_group: 'App group' }
const oktaSections = {
  bundle: 'Bundle',
  users: 'Users',
  groups: 'Groups',
  apps: 'Apps',
  groupMembers: 'Group memberships',
  appUsers: 'App user assignments',
  appGroups: 'App group assignments',
} as const

const oktaReference = (ref: OktaPreviewReference): string => {
  const label = escape(ref.label || ref.id)
  return `${ref.rowIndex === undefined ? label : `<a href="#move-in-person-${ref.rowIndex}">${label}</a>`}${ref.label ? `<span class="move-in-meta">${escape(ref.id)}</span>` : ''}`
}

const oktaFinding = (reasons: string[], resolved: string): string => reasons.length
  ? `<ul class="kept-list">${reasons.map(reason => `<li>${escape(oktaFindings[reason] ?? reason)}</li>`).join('')}</ul>`
  : escape(resolved)

const oktaOmissions = (fields: OktaMoveInPreview['omittedFields']): string => {
  const items = (Object.keys(oktaSections) as Array<keyof typeof oktaSections>).map(section => {
    const count = fields?.[section]
    return count ? `<li>${oktaSections[section]} omitted ${count} ${count === 1 ? 'field' : 'fields'}.</li>` : ''
  }).join('')
  if (fields && !items) return ''
  return `<div class="notice-panel" role="note"><strong>Fields left out of the preview</strong><p>Use the original export to review details such as app settings and assignment profiles or roles. Auth stores only the fields used for this review.</p>${items ? `<ul class="kept-list">${items}</ul>` : ''}</div>`
}

const oktaPreview = (preview: OktaMoveInPreview): string => {
  const inventoryRow = (ref: OktaPreviewReference, type: string, mode: string, next: string): string =>
    `<tr><th scope="row">${oktaReference(ref)}</th><td><span class="mobile-label">Item</span>${type}</td><td><span class="mobile-label">Source type or mode</span>${escape(mode || 'Unknown')}</td><td><span class="mobile-label">Finding</span>${oktaFinding(ref.reasons, next)}</td></tr>`
  const inventory = preview.groups.map(group => inventoryRow(group, 'Group', group.type, 'Review for manual setup')).join('') +
    preview.apps.map(app => inventoryRow(app, 'App', app.mode, 'Configure with the app owner')).join('')
  const assignments = preview.assignments.map(assignment => {
    const scope = assignment.scope ? `<span class="move-in-meta">Scope ${escape(assignment.scope)}</span>` : ''
    const priority = assignment.priority === undefined ? '' : `<span class="move-in-meta">Priority ${assignment.priority}</span>`
    return `<tr><th scope="row">${assignmentLabels[assignment.kind]}${scope}${priority}</th><td><span class="mobile-label">From (Okta ID)</span>${oktaReference(assignment.from)}</td><td><span class="mobile-label">To (Okta ID)</span>${oktaReference(assignment.to)}</td><td><span class="mobile-label">Finding</span>${oktaFinding(assignment.reasons, 'Resolved in this export')}</td></tr>`
  }).join('')
  const needsReview = preview.assignments.filter(assignment => assignment.reasons.length > 0).length
  return `<section class="panel stacked move-in-connection okta-preview" aria-labelledby="okta-preview-heading">
<div><h2 id="okta-preview-heading">Okta group and app preview</h2><p>${preview.groups.length} groups, ${preview.apps.length} apps and ${preview.assignments.length} assignment records. ${needsReview} assignment records need review.</p><p>Matches use exact Okta source IDs from this bundle. Review the inventory before configuring groups and apps in Auth. Staging records a preview only.</p></div>
${oktaOmissions(preview.omittedFields)}
${inventory ? `<div class="table-scroll" tabindex="0" role="region" aria-labelledby="okta-inventory-heading"><h3 id="okta-inventory-heading">Okta groups and apps</h3><table><thead><tr><th scope="col">Name and source ID</th><th scope="col">Item</th><th scope="col">Source type or mode</th><th scope="col">Finding</th></tr></thead><tbody>${inventory}</tbody></table></div>` : emptyState('This bundle has no groups or apps.')}
${assignments ? `<div class="table-scroll" tabindex="0" role="region" aria-labelledby="okta-assignments-heading"><h3 id="okta-assignments-heading">Okta assignment mappings</h3><table><thead><tr><th scope="col">Assignment</th><th scope="col">From (Okta ID)</th><th scope="col">To (Okta ID)</th><th scope="col">Finding</th></tr></thead><tbody>${assignments}</tbody></table></div>` : emptyState('This bundle has no assignment records.')}
</section>`
}

const batchRows = (batches: MoveInBatch[], current?: string): string => batches.length
  ? batches.map(batch => `<tr${batch.id === current ? ' aria-current="true"' : ''}><td><a href="/app/move-in?batch=${encodeURIComponent(batch.id)}">${escape(batch.file_name)}</a></td><td>${escape(sourceName(batch.source_system))}</td><td>${escape(batch.export_date)}</td><td>${batch.row_count}</td><td>${batch.admitted ?? 'Unavailable'}</td><td>${batch.format === 'okta-workforce' ? 'Applied' : batch.undone_at ? 'Undone' : 'Open'}</td></tr>`).join('')
  : '<tr><td colspan="6">No exports have been staged.</td></tr>'

const undoReport = (batch: MoveInBatch): string => {
  const report = batch.undo_report
  if (!report) return ''
  const kept = report.kept.map(item => `<li data-kept="${escape(item.email)}" data-kept-reasons="${escape(item.reasons.join(' '))}">${escape(item.email)}: ${escape(item.reasons.map(r => keptReasons[r] ?? r).join(', '))}</li>`).join('')
  return `<section class="panel" aria-labelledby="undo-heading"><h2 id="undo-heading" data-undone>Undone</h2><p>Undone ${timeElement(batch.undone_at)}. Removed ${report.removed.length}: ${escape(report.removed.join(', ') || 'nobody')}.</p>${kept ? `<p>Kept ${report.kept.length}, with the reason:</p><ul class="kept-list">${kept}</ul>` : ''}</section>`
}

const review = (model: AuthPageModel, batch: MoveInBatch, rows: MoveInRow[], preview?: OktaMoveInPreview | null): string => {
  const open = !batch.undone_at
  const sourceDetails = batch.source_system === 'sap'
    ? '<p>Auth stages one email address, one display name, the SAP active flag, and the SCIM ID and department when present. Other fields stay in the CSV, including SAP usernames, user types, alternate emails and account validity dates. Check validity dates in SAP before admitting people.</p>'
    : ''
  const previewBody = preview ? oktaPreview(preview) : preview === null
    ? '<section class="panel"><h2>Okta assignment preview unavailable</h2><p>Stage a current Okta export to review its group memberships and app assignments.</p></section>'
    : ''
  const counts = new Map<string, number>()
  for (const row of rows.filter(item => item.status === 'staged')) for (const reason of row.reasons.length ? row.reasons : ['new']) counts.set(reason, (counts.get(reason) ?? 0) + 1)
  const summary = summaryOrder.filter(key => counts.get(key)).map(key => `<span class="pill">${escape(findings[key])}: <strong>${counts.get(key)}</strong></span>`).join('')
  const admitted = rows.filter(row => row.status === 'admitted')
  const unsent = admitted.filter(row => !row.invitedAt).length
  const staged = rows.filter(row => row.status === 'staged').length
  const oktaCsv = batch.source_system === 'okta' && batch.format === 'csv'
  const oneLogin = batch.source_system === 'onelogin'
  const fieldCoverage = oktaCsv ? '<p>Auth stages the Okta ID, full name, primary email and disabled state. An email-shaped login fills a blank primary email. Auth discards the original status text, separate username and other columns, including the status-change date.</p>' : oneLogin ? '<p>Auth stages OneLogin IDs, names, email addresses and a status summary. Department appears as review context. Auth discards the original status and state text and all other columns, including usernames, login dates, groups and roles.</p>' : ''
  const selectionHelp = oktaCsv || oneLogin || batch.source_system === 'sap' ? 'Duplicate rows and accounts without a confirmed active status start unselected.' : 'Disabled-at-source and duplicate rows start unselected.'
  const next = open ? `<section class="panel" aria-labelledby="next-heading"><h2 id="next-heading">After admission</h2><div class="data-list">
<div class="data-row"><div><strong>Send invitations</strong><p>Admission sends no mail. This sends the ordinary invitation email to the ${unsent} ${unsent === 1 ? 'person' : 'people'} admitted from this file who have not been sent one.</p></div><form method="post" action="/api/auth/move-in/invite" data-auth-action data-reload="true"><input type="hidden" name="batchId" value="${escape(batch.id)}">${csrfField(model.csrf)}<button class="secondary-button" type="submit"${unsent ? '' : ' disabled'}>Send invitations</button></form></div>
<div class="data-row"><div><strong>Undo this batch</strong><p>Removes the people this file admitted who have never signed in and hold no passkey, app grant or later activity. Everyone else stays and is listed with the reason.</p></div><form method="post" action="/api/auth/move-in/undo" data-auth-action data-reload="true" data-confirm="Undo this batch? Untouched people it admitted are removed."><input type="hidden" name="batchId" value="${escape(batch.id)}">${csrfField(model.csrf)}<button class="danger-button" type="submit"${admitted.length ? '' : ' disabled'}>Undo this batch</button></form></div>
${batch.source_system === 'auth0' ? `<div class="data-row"><div><strong>Former Auth0 subjects</strong><p>A reviewed list of old Auth0 user ids and the Auth email each was admitted as, for app owners who choose to rebind. Auth never accepts a former subject as a credential.</p></div><a class="secondary-button" href="/api/auth/move-in/subjects.csv?batch=${encodeURIComponent(batch.id)}" download>Download CSV (${batch.former_subjects})</a></div>` : ''}
</div></section>` : undoReport(batch)
  return `<section class="panel move-in-review" aria-labelledby="review-heading"><div class="panel-header"><div><h2 id="review-heading">Review ${escape(batch.file_name)}</h2><p>${escape(sourceName(batch.source_system))} export dated ${escape(batch.export_date)}, staged ${timeElement(batch.created_at)}. ${rows.length} ${rows.length === 1 ? 'row' : 'rows'}.</p>${fieldCoverage}${sourceDetails}</div>${preview ? '<a class="secondary-button" href="#okta-preview-heading">Review Okta assignments</a>' : ''}</div><div class="notice-panel" role="note" data-batch-proof-notice><strong>Every row: email not yet proven.</strong> A matching address never proves ownership. Admission creates invitations only: no password, factor, administrator right, app role, group permission or session is carried, and each person must open the email link in their own browser to sign in. Context labels are not permissions.</div><div class="domain-list move-in-summary">${summary || '<span class="muted">No rows are waiting for review.</span>'}</div></section>
<form method="post" action="/api/auth/move-in/admit" data-auth-action data-reload="true"><input type="hidden" name="batchId" value="${escape(batch.id)}">${csrfField(model.csrf)}<section class="table-panel move-in-table" aria-label="Staged people"><div class="table-scroll" tabindex="0" role="region" aria-label="Staged people table"><table><colgroup><col class="move-in-check"><col class="move-in-name"><col class="move-in-email"><col class="move-in-context"><col class="move-in-finding"></colgroup><thead><tr><th scope="col">Admit</th><th scope="col">Name and source id</th><th scope="col">Email</th><th scope="col">Context</th><th scope="col">Finding</th></tr></thead><tbody>${reviewRows(rows, open)}</tbody></table></div><footer class="table-footer"><span>${selectionHelp} ${staged} waiting.</span>${open && staged ? '<button class="primary-button" type="submit">Admit selected</button>' : ''}</footer></section></form>${previewBody}${next}`
}

const oktaEntities: Record<string, string> = {
  users: 'People', groups: 'Groups', memberships: 'Group memberships', apps: 'Applications',
  appUserAssignments: 'Application user assignments', appGroupAssignments: 'Application group assignments',
}
function oktaReceipt(batch: MoveInBatch, receipt?: OktaWorkforceReceipt | null): string {
  const counts = receipt ? Object.entries(receipt.entities).map(([kind, total]) =>
    `<tr><th scope="row">${escape(oktaEntities[kind] ?? kind)}</th><td>${total.in}</td><td>${total.carried}</td><td>${total.reportedNotCarried}</td></tr>`).join('') : ''
  return `<section class="panel" aria-labelledby="okta-receipt-heading"><h2 id="okta-receipt-heading">Okta import receipt</h2><p>${escape(batch.file_name)} · ${escape(batch.export_date)}</p>${receipt ?
    `<div class="table-scroll"><table><thead><tr><th scope="col">Entity</th><th scope="col">In file</th><th scope="col">Carried</th><th scope="col">Reported as skipped</th></tr></thead><tbody>${counts}</tbody></table></div><p><a href="/api/auth/move-in?batch=${encodeURIComponent(batch.id)}">View the receipt and row reasons as JSON</a>.</p>` :
    '<p>The row receipt is no longer available.</p>'}</section>`
}

export function renderMoveInPage(model: AuthPageModel): string {
  const moveIn = model.moveIn ?? { batches: [], batch: null, rows: [] }
  const batches = asArray<MoveInBatch>(moveIn.batches)
  const today = new Date().toISOString().slice(0, 10)
  const stage = `<section class="panel" aria-labelledby="stage-heading"><div class="panel-header"><div><h2 id="stage-heading">Stage an export</h2><p>Choose a user list exported from Google Workspace (CSV or JSON), Microsoft Entra (CSV), Auth0 (CSV or NDJSON), Okta (User Accounts CSV, Users API JSON or migration bundle), JumpCloud (CSV or JSON), OneLogin (User Details CSV), or SAP Cloud Identity Services (Export Users CSV). Staged rows cannot sign in, receive no mail and appear only on this page. First choose Confirm my email in <a href="/app/methods#email-confirmation">Sign-in methods</a> and complete the link in this browser within ten minutes. See MOVE-IN.md for what moves and what does not.</p></div></div><form class="inline-form" method="post" action="/api/auth/move-in/stage" data-move-in-upload><div class="field"><label for="move-in-file">Export file</label><input id="move-in-file" name="file" type="file" accept=".csv,.json,.ndjson,.txt,text/csv,application/json" required></div><div class="field"><label for="move-in-date">Exported on</label><input id="move-in-date" name="exportDate" type="date" value="${today}" required></div><button type="submit">Stage file</button></form></section>`
  const list = `<section class="table-panel move-in-batches" aria-label="Staged exports"><div class="table-scroll" tabindex="0" role="region" aria-label="Staged exports table"><table><thead><tr><th scope="col">File</th><th scope="col">Source</th><th scope="col">Exported</th><th scope="col">Rows</th><th scope="col">Admitted</th><th scope="col">State</th></tr></thead><tbody>${batchRows(batches, moveIn.batch?.id)}</tbody></table></div></section>`
  const body = moveIn.batch?.format === 'okta-workforce' ? oktaReceipt(moveIn.batch, moveIn.oktaReceipt)
    : moveIn.batch ? review(model, moveIn.batch, asArray<MoveInRow>(moveIn.rows), moveIn.oktaPreview) : batches.length ? '' : emptyState('Stage an export to review it here.')
  const toolbar = '<div class="toolbar"><a class="action" href="/app/people">Back to People</a></div>'
  const campaigns=campaignPanels(model)+federationPanels(model)+directorySourcePanels(model)
  return moveIn.batch ? `${toolbar}${body}${campaigns}${list}${stage}` : `${toolbar}${campaigns}${stage}${list}${body}`
}
