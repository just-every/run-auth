import type { AuthPageModel } from '../model.js'
import { csrfField, escape, timeElement } from '../helpers.js'

export function reportSchedulesPanel(model: AuthPageModel): string {
  const data = model.reportSchedules
  if (!data) return ''
  const groups = new Map(data.groups.map(group => [group.id, group.name]))
  const csrf = csrfField(model.csrf)
  const schedules = data.schedules.map(schedule => `<article class="data-row">
    <div><strong>${escape(groups.get(schedule.groupId))}</strong><p>${escape(schedule.recipients.join(', '))}</p></div>
    <div><p>Next run ${timeElement(schedule.nextAt)}</p>${schedule.lastAt === null ? '' : `<p>Last run ${timeElement(schedule.lastAt)} · ${schedule.rowCount} rows · ${schedule.sent} of ${schedule.recipients.length} emails sent</p>`}</div>
    <form method="post" action="/api/auth/reports/mfa-enrollment/schedules/disable" data-auth-action data-reload="true"
      data-confirm="Stop this weekly report and expire its existing links?">
      ${csrf}<input type="hidden" name="id" value="${escape(schedule.id)}"><button type="submit" class="quiet-button">Stop schedule</button>
    </form>
  </article>`).join('')
  const create = data.groups.length && data.people.length ? `<form class="directory-form" method="post" action="/api/auth/reports/mfa-enrollment/schedules" data-auth-action data-reload="true">
    ${csrf}<div class="field-grid">
      <div class="field"><label for="mfa-report-group">Group</label><select id="mfa-report-group" name="groupId" required><option value="">Select a group</option>${data.groups.map(group => `<option value="${escape(group.id)}">${escape(group.name)}</option>`).join('')}</select></div>
      <div class="field"><label for="mfa-report-first-run">First run (UTC)</label><input id="mfa-report-first-run" type="datetime-local" name="firstRunAt" required></div>
      <div class="field"><label for="mfa-report-recipients">Recipients</label><select id="mfa-report-recipients" name="recipients" multiple required aria-describedby="mfa-report-help">${data.people.map(person => `<option value="${escape(person.id)}">${escape(person.email)}</option>`).join('')}</select></div>
    </div><p id="mfa-report-help">Choose up to 20 people with verified work email and export rights for the group. The first run must be within seven days.</p>
    <button type="submit" class="secondary-button">Schedule weekly report</button>
  </form>` : '<p>Add a group and a person with a verified work email to create a schedule.</p>'
  return `<section class="panel stacked" aria-labelledby="mfa-report-schedules-heading">
    <div class="panel-header"><div><h2 id="mfa-report-schedules-heading">Scheduled MFA enrollment reports</h2>
    <p>Capture a group’s MFA enrollment weekly and email a CSV download link. Links expire after seven days.</p></div></div>
    ${data.mailAvailable ? '' : '<p role="status">Email delivery is unavailable until Auth mail is configured.</p>'}
    ${schedules ? `<div class="data-list">${schedules}</div>` : ''}${create}
  </section>`
}
