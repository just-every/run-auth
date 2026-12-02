import assert from 'node:assert/strict';
import {test} from 'node:test';
import {parseExport} from '../../src/auth/move-in/parse.mjs';
import {admit, byEmail, count, ownerInstall, post, review, stage, staged} from './move-in-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';

const file = 'onelogin-user-details.csv';
const email = 'ines@riverstone.example.com';

test("OneLogin User Details stages supported fields, admits each source ID once and preserves employer scope",async t=>{
 t.diagnostic("OneLogin accepts title-cased headings with optional report columns omitted");
 await parseOneLoginHeadings(t);
 t.diagnostic("OneLogin User Details stages documented fields, flags awkward rows and admits once");
 await admitReviewedOneLoginRows(t);
 t.diagnostic("OneLogin IDs with conflicting emails require a corrected export and admit only once across uploads");
 await admitOneLoginIdOnce(t);
 t.diagnostic("OneLogin batches and admissions stay in the employer that staged them");
 await isolateOneLoginAdmissions(t);
});

function parseOneLoginHeadings() {
 const {rows: [row]} = parseExport({
  fileName: file,
  exportDate: '2026-10-11',
  text: 'Email,First Name,Last Name,Status,State,User ID\njo@example.com,Jo,Park,ACTIVE,Approved,1047617\n',
 });
 assert.deepEqual(
  [row.sourceSystem, row.sourceId, row.email, row.displayName, row.disabled],
  ['onelogin', '1047617', 'jo@example.com', 'Jo Park', false]
 );
}

async function admitReviewedOneLoginRows(t) {
 const {r, cookie} = await ownerInstall(t);
 const beforeMail = (await r.mails()).length;
 const batchId = await staged(r, cookie, file);
 const {source_system, format, export_date} = await r.db.prepare(
  'SELECT source_system, format, export_date FROM auth_import_batches WHERE id=?'
 ).bind(batchId).first();
 assert.deepEqual([source_system, format, export_date], ['onelogin', 'csv', '2026-10-11']);

 const rows = await review(r, cookie, batchId);
 assert.equal(rows.length, 16);
 const ines = byEmail(rows, email);
 assert.deepEqual(
  [ines.sourceId, ines.displayName, ines.disabled, ines.groups, ines.selected],
  ['1047601', 'Inés "Ness" Martín, Jr.', false, ['Department Research, Development & Quality'], true]
 );
 assert.equal(rows[1].displayName, 'Céline Nguyễn');
 assert.equal(rows[2].displayName, 'あゆみ');
 assert.equal(rows[8].displayName, null);
 assert.equal(rows[8].disabled, null);
 assert.deepEqual(rows[8].groups, []);
 assert.deepEqual(rows[8].reasons, ['unconfirmed_source_status']);
 assert.equal(rows[8].selected, false);
 assert.equal(rows[3].email, null, 'a username is not a substitute for the email column');
 for (const row of rows.slice(3, 5)) {
  assert.deepEqual(row.reasons, ['invalid_email']);
  assert.equal(row.admittable, false);
 }
 for (const row of rows.slice(5, 8)) {
  assert.deepEqual(row.reasons, ['duplicate_in_file']);
  assert.equal(row.selected, false);
 }
 assert.equal(rows[5].email, rows[6].email, 'email matching folds case');
 for (const row of [rows[1], ...rows.slice(9, 14)]) {
  assert.equal(row.disabled, true);
  assert.deepEqual(row.reasons, ['disabled_at_source']);
  assert.equal(row.selected, false);
 }
 assert.doesNotMatch(JSON.stringify(rows), /Administrators|2025-02-12/);

 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 1);
 const admitted = await admit(r, cookie, batchId, [ines.idx, rows[3].idx, rows[4].idx]);
 assert.equal(admitted.status, 200);
 assert.equal((await admitted.json()).admitted, 1);
 assert.deepEqual(await r.db.prepare(
  'SELECT display_name, role, status FROM oa_operators WHERE email=?'
 ).bind(email).first(), {display_name: ines.displayName, role: 'member', status: 'invited'});

 const repeat = await stage(r, cookie, file);
 assert.equal(repeat.status, 200);
 assert.deepEqual(await repeat.json(), {batchId, duplicate: true});
 assert.equal((await (await admit(r, cookie, batchId, [ines.idx])).json()).admitted, 0);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM auth_import_batches'), 1);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM auth_import_rows'), 16);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 2);
 assert.equal((await r.mails()).length, beforeMail);
}

async function admitOneLoginIdOnce(t) {
 const {r, cookie} = await ownerInstall(t);
 const original = 'jo@example.com';
 const updated = 'jo.park@example.com';
 async function upload(...emails) {
  const text = 'User Id,Email,Status,State\n' + emails.map(address => '1047617,' + address + ',Active,Approved').join('\n');
  const response = await stage(r, cookie, file, {text});
  assert.equal(response.status, 201);
  return (await response.json()).batchId;
 }

 const conflicting = await upload(original, updated);
 for (const row of await review(r, cookie, conflicting)) {
  assert.deepEqual(row.reasons, ['conflicting_source_id']);
  assert.equal(row.admittable, false);
 }
 assert.equal((await (await admit(r, cookie, conflicting, [0, 1])).json()).admitted, 0);

 const batches = [await upload(original), await upload(updated)];
 const results = await Promise.all(batches.map(async batch => {
  const response = await admit(r, cookie, batch, [0]);
  assert.equal(response.status, 200);
  return response.json();
 }));
 assert.equal(results.filter(result => result.admitted === 1).length, 1);
 const rejected = results.findIndex(result => result.admitted === 0);
 assert.deepEqual(results[rejected].skipped[0].reasons, ['existing_source_id']);
 const [row] = await review(r, cookie, batches[rejected]);
 assert.deepEqual(row.reasons, ['existing_source_id']);
 assert.equal(row.admittable, false);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 2);
}

async function isolateOneLoginAdmissions(t) {
 const {r, cookie} = await ownerInstall(t);
 async function employer(name) {
  const created = await r.call('/api/auth/organizations/create', post({name}, cookie));
  assert.equal(created.status, 201);
  const {id} = await created.json();
  const client = {
   origin: r.origin,
   mails: () => r.mails(),
   call: (path, options) => r.call('/org/' + id + path, options),
  };
  const owner = await register(client, await emailSession(client, 'owner@example.com'));
  return {client, cookie: owner.cookie};
 }
 const a = await employer('Riverstone Studio');
 const b = await employer('Juniper Studio');
 const batchA = await staged(a.client, a.cookie, file);
 assert.equal((await stage(b.client, a.cookie, file)).status, 401);
 assert.deepEqual(await review(b.client, b.cookie, batchA), []);
 assert.equal((await admit(b.client, b.cookie, batchA, [0])).status, 404);

 const batchB = await staged(b.client, b.cookie, file);
 assert.notEqual(batchB, batchA, 'identical file contents have independent employer batches');
 const admitted = await admit(a.client, a.cookie, batchA, [0]);
 assert.equal(admitted.status, 200);
 assert.equal((await admitted.json()).admitted, 1);
 assert.equal(byEmail(await review(b.client, b.cookie, batchB), email).status, 'staged');
 for (const [client, session] of [[b.client, b.cookie], [r, cookie]]) {
  const people = await client.call('/api/auth/people', {cookie: session});
  assert.equal(people.status, 200);
  assert.equal(byEmail(await people.json(), email), undefined);
 }
 const admittedB = await admit(b.client, b.cookie, batchB, [0]);
 assert.equal(admittedB.status, 200);
 assert.equal((await admittedB.json()).admitted, 1);
}
