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

export async function measureProtocol(ctx, request, dispatch) {
 const endpoint = endpointOf(request);
 if (!endpoint) return dispatch(ctx);
 const month = utcMonth(ctx.now());
 const clock = ctx.performanceNow ?? (() => performance.now());
 const start = clock();
 let excluded = 0;
 // Hook exchanges are awaited sequentially inside the measured request.
 const outsideProcessing = async work => {
  const before = clock();
  try { return await work(); }
  finally { excluded += clock() - before; }
 };
 try {
  return await dispatch({...ctx, outsideProcessing});
 } finally {
  const duration = Math.max(0, Math.round(clock() - start - excluded));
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
 const months = new Map([[current, new Map()]]);
 for (const row of rows) {
  if (!months.has(row.month)) months.set(row.month, new Map());
  months.get(row.month).set(row.endpoint, row);
 }
 return {months: Array.from(months, ([month, counts]) => ({
  month, metrics: endpoints.map(endpoint => {
   const row = counts.get(endpoint);
   return {endpoint, samples: row?.samples ?? 0, p95Ms: row?.p95Ms ?? null};
  }),
 }))};
}
