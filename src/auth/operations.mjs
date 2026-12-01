import {all, fail, requireSession, run} from './core.mjs';
import {SSO_PATH, RESUME_PATH} from './saml/sso.mjs';

const endpoints = ['authorization', 'saml', 'token', 'userinfo'];
const utcMonth = time => new Date(time).toISOString().slice(0, 7);

function endpointOf(request) {
 const path = new URL(request.url).pathname;
 if (request.method === 'GET') {
  if (path === '/oidc/authorize' || path === '/oidc/authorize/resume') return 'authorization';
  if (path === RESUME_PATH || /^\/saml\/launch\/[^/]+$/.test(path)) return 'saml';
 } else if (request.method === 'POST') {
  if (path === '/oidc/token') return 'token';
 } else return null;
 if (path === SSO_PATH) return 'saml';
 if (path === '/oidc/userinfo') return 'userinfo';
 return null;
}

export function requestStart(now = Date.now, clock = () => performance.now()) {
 return {time: now(), tick: clock()};
}

export async function measureProtocol(ctx, request, started, dispatch) {
 const endpoint = endpointOf(request);
 if (!endpoint) return dispatch(ctx);
 const month = utcMonth(started.time);
 const clock = ctx.performanceNow ?? (() => performance.now());
 let excluded = 0;
 // Hook exchanges are awaited sequentially inside the measured request.
 const outsideProcessing = async (signal, work) => {
  const before = clock();
  let waiting = true;
  // A timed-out exchange may settle after Auth has already resumed processing.
  const resume = () => {
   if (waiting) excluded += clock() - before;
   waiting = false;
  };
  signal.addEventListener('abort', resume, {once: true});
  try { return await work(); }
  finally {
   signal.removeEventListener('abort', resume);
   resume();
  }
 };
 try {
  return await dispatch({...ctx, outsideProcessing});
 } finally {
  const duration = Math.max(0, Math.round(clock() - started.tick - excluded));
  const write = run(ctx, `INSERT INTO auth_protocol_latency(month, endpoint, duration_ms, samples)
    VALUES (?, ?, ?, 1) ON CONFLICT(month, endpoint, duration_ms)
    DO UPDATE SET samples = samples + 1`, month, endpoint, duration)
   .catch(() => console.warn('Auth could not record a protocol timing sample.'));
  if (ctx.waitUntil) ctx.waitUntil(write);
  else await write;
 }
}

export async function operationsReport(ctx, request) {
 const owner = await requireSession(ctx, request, true);
 if (owner.role !== 'owner') fail('owner_required', 403);
 // Each duration is weighted by its request count, including ties.
 const rows = await all(ctx, `WITH ranked AS (
   SELECT month, endpoint, duration_ms,
     SUM(samples) OVER (PARTITION BY month, endpoint) AS total,
     SUM(samples) OVER (PARTITION BY month, endpoint ORDER BY duration_ms) AS cumulative
   FROM auth_protocol_latency
  )
  SELECT month, endpoint, total AS samples, MIN(duration_ms) AS p95Ms FROM ranked
  WHERE cumulative * 100 >= total * 95
  GROUP BY month, endpoint, total ORDER BY month DESC`);
 const current = utcMonth(ctx.now());
 // Keep empty calendar months visible between the first observation and today.
 const months = new Map();
 const oldest = rows.at(-1)?.month ?? current;
 const cursor = new Date(current + '-01T00:00:00Z');
 do {
  months.set(utcMonth(cursor), new Map());
  cursor.setUTCMonth(cursor.getUTCMonth() - 1);
 } while (utcMonth(cursor) >= oldest);
 for (const row of rows) {
  if (!months.has(row.month)) months.set(row.month, new Map());
  months.get(row.month).set(row.endpoint, row);
 }
 return {operator: ctx.installationOperator ?? 'Installation owner', months: Array.from(months, ([month, counts]) => ({
  month, metrics: endpoints.map(endpoint => {
   const row = counts.get(endpoint);
   return {endpoint, samples: row?.samples ?? 0, p95Ms: row?.p95Ms ?? null};
  }),
 }))};
}
