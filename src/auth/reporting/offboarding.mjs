import {fail} from '../core.mjs';

const HOUR = 3600000;
const DAY = 24 * HOUR;
const unknown = 'unknown';
const iso = value => value == null ? unknown : new Date(value).toISOString();

export const OFFBOARDING_LOG = `
  SELECT a.event,a.subject_id AS person_id,a.created_at AS at,d.detail,a.id AS sequence
    FROM auth_activity a LEFT JOIN auth_activity_details d ON d.activity_id=a.id
    WHERE a.event IN ('person_terminated','person_rehired','offboarding_scim')
  UNION ALL
  SELECT 'person_rehired',p.target,p.decided_at,NULL,0
    FROM auth_agent_proposals p WHERE p.kind='restore_person' AND p.status='done'
    AND NOT EXISTS(SELECT 1 FROM auth_activity a WHERE a.event='person_rehired' AND a.subject_id=p.target AND a.created_at=p.decided_at)
  ORDER BY at,sequence
`;

export function reportPeriod(query) {
  const from = query.get('from'), to = query.get('to');
  const parse = value => {
    if (value === null) return null;
    const time = Date.parse(value);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isFinite(time) || iso(time).slice(0,10) !== value) fail('invalid_report_filter');
    return time;
  };
  const start = parse(from), end = parse(to);
  if (start !== null && end !== null && start > end) fail('invalid_report_filter');
  return {from, to, start: start ?? -Infinity, end: end === null ? Infinity : end + DAY};
}

function byPerson(records, key) {
  const index = new Map();
  for (const row of records) {
    const person = row[key];
    if (!index.has(person)) index.set(person, []);
    index.get(person).push(row);
  }
  return index;
}

function episodes(person, log) {
  const history = [];
  let open;
  for (const entry of log ?? []) {
    if (open) open.end = entry.at;
    open = null;
    if (entry.event !== 'person_terminated') continue;
    const detail = JSON.parse(entry.detail ?? '{}');
    open = {id: entry.sequence, at: entry.at, end: Infinity, apps: detail.offboardingApps,
      portableTiming: detail.offboardingVersion === 1, legacyApps: detail.apps?.lost ?? []};
    history.push(open);
  }
  // Old audit entries were written after provisioning. The retained directory
  // timestamp marks the actual change for a person who is still terminated.
  if (person.state === 'terminated' && open && !open.apps) open.at = person.terminatedAt;
  if (person.state === 'terminated' && (!open || open.at !== person.terminatedAt)) {
    history.push({at: person.terminatedAt, end: Infinity, legacyApps: []});
  }
  return history;
}

function appTimings(episode, work, saved) {
  const apps = new Map((episode.apps ?? episode.legacyApps).map(app => [app.appId, {...app}]));
  for (const row of saved ?? []) {
    const app = apps.get(row.appId);
    if (!app) continue;
    app.eventAt = Math.min(app.eventAt ?? Infinity, row.eventAt);
    app.dispatchedAt = Math.min(app.dispatchedAt ?? Infinity, row.dispatchedAt);
    if (row.verifiedAt !== null) app.verifiedAt = Math.min(app.verifiedAt ?? Infinity, row.verifiedAt);
  }
  for (const row of work) {
    if (row.event_at < episode.at || row.event_at >= episode.end) continue;
    if (!episode.apps && row.reason === 'person_terminated' && !apps.has(row.app_id)) {
      apps.set(row.app_id, {appId: row.app_id, app: row.name});
    }
    const app = apps.get(row.app_id);
    if (!app || ['create','update'].includes(row.operation)) continue;
    if (episode.portableTiming && (app.dispatchedAt !== undefined || row.reason !== 'person_terminated')) continue;
    app.eventAt = Math.min(app.eventAt ?? Infinity, row.event_at);
    if (episode.portableTiming) continue;
    // A no-op is labelled verified by the queue even when there was no
    // managed account to read back. It is not a dispatch or remote proof.
    if (row.operation === 'none') continue;
    if (row.dispatched_at !== null && row.dispatched_at < episode.end) {
      app.dispatchedAt = Math.min(app.dispatchedAt ?? Infinity, row.dispatched_at);
    }
    if (row.state === 'verified' && ['delete','deactivate'].includes(row.operation) &&
        row.verified_at !== null && row.verified_at < episode.end) {
      app.verifiedAt = Math.min(app.verifiedAt ?? Infinity, row.verified_at);
    }
  }
  return [...apps.values()].sort((a,b) => a.appId.localeCompare(b.appId));
}

export function offboardingRows({people, log, provisioning, common, visibleApp, period, currentOnly}) {
  const history = byPerson(log.filter(row => row.event !== 'offboarding_scim'), 'person_id');
  const work = byPerson(provisioning, 'subject_id');
  const saved = byPerson(log.filter(row => row.event === 'offboarding_scim').map(row => JSON.parse(row.detail ?? '{}')), 'terminationId');
  return people.flatMap(person => {
    const changes = episodes(person, history.get(person.id));
    const selected = currentOnly
      ? changes.filter(episode => person.state === 'terminated' && episode.end === Infinity && episode.at === person.terminatedAt)
      : changes.filter(({at}) => at >= period.start && at < period.end);
    return selected.map(episode => {
      const apps = appTimings(episode, work.get(person.id) ?? [], saved.get(episode.id));
      const visible = apps.filter(app => visibleApp(person.id, app.appId));
      const hidden = visible.length < apps.length;
      const unresolved = visible.filter(app => app.verifiedAt === undefined);
      const remoteVerifiedAt = !hidden && visible.length && !unresolved.length
        ? Math.max(...visible.map(app => app.verifiedAt)) : null;
      const fullDeprovisionAt = episode.apps && !hidden && !unresolved.length
        ? Math.max(episode.at, remoteVerifiedAt ?? episode.at) : null;
      const completeWithin = duration => fullDeprovisionAt === null
        ? (episode.apps && !hidden ? false : unknown) : fullDeprovisionAt - episode.at <= duration;
      return {...common(person), terminationEffectiveAt: iso(episode.at), leaverEventAt: iso(episode.at),
        localDenialAt: iso(episode.apps ? episode.at : null), fullDeprovisionAt: iso(fullDeprovisionAt), remoteVerifiedAt: iso(remoteVerifiedAt),
        apps: visible.map(app => ({appId: app.appId, app: app.app, eventAt: iso(app.eventAt),
          dispatchedAt: iso(app.dispatchedAt), verifiedAt: iso(app.verifiedAt)})),
        unresolvedApps: [...new Set(unresolved.map(app => app.app))], unresolvedOutsideScope: hidden ? unknown : false,
        sourceObservedAt: unknown, timingQualification: episode.apps ? 'native offboarding' : 'legacy record with incomplete evidence',
        completedWithin1Hour: completeWithin(HOUR), completedWithin24Hours: completeWithin(DAY)};
    });
  });
}

export function summarizeTimeliness(rows) {
  const totalLeavers = rows.length;
  const within1Hour = rows.filter(row => row.completedWithin1Hour === true).length;
  const within24Hours = rows.filter(row => row.completedWithin24Hours === true).length;
  const percent = count => totalLeavers ? 100 * (count / totalLeavers) : null;
  return {totalLeavers, within1Hour, within24Hours, within1HourPercent: percent(within1Hour), within24HoursPercent: percent(within24Hours)};
}
