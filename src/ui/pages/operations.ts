import type { AuthPageModel } from '../model.js'
import { escape } from '../helpers.js'

const endpoints = {
  authorization: { label: 'OAuth authorization', target: 300 },
  saml: { label: 'SAML sign-in', target: 300 },
  token: { label: 'Token', target: 200 },
  userinfo: { label: 'UserInfo', target: 200 },
}

interface Month {
  month: string
  metrics: Array<{ endpoint: keyof typeof endpoints; samples: number; p95Ms: number | null }>
}
export interface OperationsReport { operator: string; months: Month[] }

function monthTable({ month, metrics }: Month): string {
  const rows = metrics.map(({ endpoint, samples, p95Ms }) => {
    const { label, target } = endpoints[endpoint]
    return `<tr><th scope="row">${label}</th><td>${samples.toLocaleString('en-US')}</td><td>${p95Ms === null ? 'No data' : p95Ms + ' ms'}</td><td>≤ ${target} ms</td></tr>`
  }).join('')
  return `<div class="table-scroll" tabindex="0" role="region" aria-label="Performance for ${escape(month)}"><table><thead><tr><th scope="col">Request</th><th scope="col">Samples</th><th scope="col">p95</th><th scope="col">US edge target</th></tr></thead><tbody>${rows}</tbody></table></div>`
}

export function renderOperationsPage(model: AuthPageModel): string {
  const report = model.operations
  if (!report) return ''
  return `<section class="panel stacked"><div class="panel-header"><div><h2>Monthly sign-in latency</h2><p>Installation operator: ${escape(report.operator)}</p><p>Each sample times one protocol request handled by this issuer, including redirects and refusals. Authorization and SAML sign-in continuations count as separate requests. Timing starts when the Worker receives the request and ends when Auth prepares its response. Browser interaction and time waiting on external sign-in hooks are excluded.</p><p>Requests are grouped by their UTC start month. The p95 is the smallest whole-millisecond duration that covers at least 95% of samples. Timing history stays on this installation and is excluded from exports.</p></div></div>
    ${report.months.map((month, index) => index === 0
      ? `<h3>${escape(month.month)} (UTC)</h3>${monthTable(month)}`
      : `<details><summary>${escape(month.month)} (UTC)</summary>${monthTable(month)}</details>`).join('')}
  </section>`
}
