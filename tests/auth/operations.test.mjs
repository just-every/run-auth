import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixture} from './protocol-helpers.mjs';
import {register} from './webauthn.mjs';
import {passkeyPerson} from './agents-helpers.mjs';
import {cookieOf, emailSession} from './runtime.mjs';
import {hookServer} from './hooks-server.mjs';
import {field} from './saml-helpers.mjs';

const endpoint = '/api/auth/operations';
async function report(runtime, cookie) {
 const response = await runtime.call(endpoint, {cookie});
 assert.equal(response.status, 200);
 assert.equal(response.headers.get('cache-control'), 'no-store');
 return (await response.json()).months;
}
function month(month, authorization, saml, token, userinfo) {
 return {month, metrics: Object.entries({authorization, saml, token, userinfo}).map(([endpoint, value]) => ({
  endpoint, samples: value?.[0] ?? 0, p95Ms: value?.[1] ?? null,
 }))};
}

test('Operations measures monthly protocol p95 and counts across restart, privately for each company', async t => {
 const r = await fixture(t, {now: Date.parse('2027-01-31T23:45:00Z')});
 r.cookie = (await register(r, r.cookie)).cookie;
 const admin = await passkeyPerson(r, 'admin', 'admin@example.com', 'admin');
 const member = await passkeyPerson(r, 'staff', 'staff@example.com', 'member');
 assert.equal((await r.call(endpoint)).status, 401);
 for (const cookie of [admin.cookie, member.cookie]) {
  assert.equal((await r.call(endpoint, {cookie})).status, 403);
 }
 const weakOwner = await emailSession(r, 'owner@example.com');
 assert.equal((await r.call(endpoint, {cookie:weakOwner})).status, 403);
 assert.deepEqual(await report(r, r.cookie), [month('2027-01')]);

 const edge = await hookServer(t);
 r.edges = edge.edges;
 const configure = (path, data) => r.call('/api/auth/' + path, {method:'POST', cookie:r.cookie, data});
 assert.equal((await configure('hooks/register', {
  point:'token', clientId:'app', url:'https://hooks.example.com/rer-token', allowedFields:['cost_center'],
 })).status, 201);
 const created = await configure('company-apps/create', {
  entityId:'https://sp.example.com', acsUrl:'https://sp.example.com/acs', idpInitiated:true,
 });
 assert.equal(created.status, 201);
 const app = await created.json();
 assert.equal((await configure('company-apps/assign', {appId:app.id, principalType:'person', principalId:'owner'})).status, 200);

 r.performanceTicks = [0, 42];
 const grant = await r.authorize();
 assert.equal(grant.response.status, 302);
 assert.ok(grant.code);
 // The token handler spends 9 seconds at the signed hook and 27 ms in Auth.
 r.performanceTicks = [0, 6, 9006, 9027];
 const redeemed = await r.redeem(grant);
 assert.equal(redeemed.status, 200);
 const {access_token} = await redeemed.json();
 assert.equal(edge.received.length, 1);

 r.performanceTicks = [0, 72];
 const assertion = await r.call('/saml/launch/' + app.id, {cookie:r.cookie});
 assert.equal(assertion.status, 200);
 assert.ok(field(await assertion.text(), 'SAMLResponse'));

 // An SP posts a request, then the browser resumes on Auth after a pause.
 const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
   xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_operations" Version="2.0"
   IssueInstant="${new Date(r.now).toISOString()}"><saml:Issuer>https://sp.example.com</saml:Issuer></samlp:AuthnRequest>`;
 const pending = await r.call('/saml/sso', {method:'POST', form:{SAMLRequest:Buffer.from(xml).toString('base64')},
  headers:{origin:'https://sp.example.com'}, performanceTicks:[0, 16]});
 assert.equal(pending.status, 303);
 const resume = pending.headers.get('location');
 assert.ok(resume.startsWith('/saml/resume?'));
 r.now += 60_000;
 const resumed = await r.call(resume, {cookie:r.cookie + '; ' + cookieOf(pending), performanceTicks:[0, 91]});
 assert.equal(resumed.status, 200);
 assert.ok(field(await resumed.text(), 'SAMLResponse'));

 // Twenty UserInfo requests: rank 19 is 81 ms. The maximum and the
 // unweighted percentile of the three distinct durations are both 999 ms.
 const statuses = await Promise.all(Array.from({length:20}, async (_, i) => {
  const duration = i < 18 ? 12 : i === 18 ? 81 : 999;
  const response = await r.call('/oidc/userinfo', {
   headers:{authorization:'Bearer ' + access_token}, performanceTicks:[0, duration],
  });
  return response.status;
 }));
 assert.ok(statuses.every(status => status === 200));
 const january = month('2027-01', [1,42], [3,91], [1,27], [20,81]);
 assert.deepEqual(await report(r, r.cookie), [january]);

 // The unauthenticated request at a second issuer must not change January.
 const company = await configure('organizations/create', {name:'Second company'});
 assert.equal(company.status, 201);
 const prefix = '/org/' + (await company.json()).id;
 const other = {origin:r.origin, mails:r.mails, call:(path, options) => r.call(prefix + path, options)};
 const otherOwner = await register(other, await emailSession(other, 'owner@example.com'));
 assert.equal((await other.call(endpoint, {cookie:r.cookie})).status, 401);
 assert.deepEqual(await report(other, otherOwner.cookie), [month('2027-01')]);
 assert.equal((await other.call('/oidc/userinfo', {performanceTicks:[0, 0]})).status, 401);
 assert.deepEqual(await report(other, otherOwner.cookie), [month('2027-01', null, null, null, [1,0])]);
 assert.deepEqual(await report(r, r.cookie), [january]);

 r.now = Date.parse('2027-02-01T00:00:00Z');
 await r.restart();
 assert.deepEqual(await report(r, r.cookie), [month('2027-02'), january]);
 // A refusal counts once. Discovery, metadata and unsupported methods do not.
 r.performanceTicks = [0, 58];
 assert.equal((await r.call('/oidc/authorize/resume')).status, 400);
 assert.equal((await r.call('/saml/metadata')).status, 200);
 assert.equal((await r.call('/.well-known/openid-configuration')).status, 200);
 assert.equal((await r.call('/oidc/userinfo', {method:'PUT'})).status, 405);
 assert.deepEqual(await report(r, r.cookie), [month('2027-02', [1,58]), january]);
});
