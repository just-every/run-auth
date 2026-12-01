import assert from 'node:assert/strict';
import {test} from 'node:test';
import {parseExport} from '../../src/auth/move-in/parse.mjs';
import {admit, byEmail, count, ownerInstall, post, review, stage, staged} from './move-in-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';

const file = 'sap-export-users.csv';
const email = 'ines@meridian.example.com';

test("SAP Export Users stages supported fields, applies primary address and admission rules, and preserves employer scope",async t=>{
 t.diagnostic("SAP accepts the default export columns without optional names or SCIM IDs");
 await parseDefaultSapColumns(t);
 t.diagnostic("SAP picks an exported primary address or the first populated index");
 await selectSapAddress(t);
 t.diagnostic("SAP exports stage reviewable rows and admit each selected address once");
 await admitReviewedSapRows(t);
 t.diagnostic("SAP blocks conflicting and concurrent admissions for the same SCIM ID");
 await admitSapIdOnce(t);
 t.diagnostic("SAP batches and admissions stay in the employer that owns them");
 await isolateSapAdmissions(t);
});

function parseDefaultSapColumns() {
 const result = parseExport({
  fileName: 'users.csv',
  exportDate: '2026-10-11',
  text: '\uFEFFactive,userName,userType,emails[0].display,emails[0].primary,emails[0].type,emails[0].value\r\n' +
   'FALSE,EID00871,employee,,TRUE,work,jo@example.com\r\n',
 });
 const [row] = result.rows;
 assert.equal(result.sourceSystem, 'sap');
 assert.equal(result.format, 'csv');
 assert.deepEqual([row.email, row.displayName, row.sourceId, row.disabled], ['jo@example.com', null, null, true]);
}

function selectSapAddress() {
 const {rows} = parseExport({
  fileName: 'users.csv',
  exportDate: '2026-10-11',
  text: 'active,userName,emails[10].value,emails[10].primary,emails[3].value,emails[3].primary,emails[0].value,emails[0].primary\n' +
   'TRUE,EID00871,primary@example.com,TRUE,alternate@example.com,FALSE,first@example.com,FALSE\n' +
   'TRUE,EID00872,later@example.com,FALSE,fallback@example.com,FALSE,,TRUE\n' +
   'TRUE,EID00873,alternate@example.com,FALSE,invalid-primary,TRUE,first@example.com,FALSE\n',
 });
 assert.deepEqual(rows.map(row => [row.email, row.emailProblem]), [
  ['primary@example.com', null], ['fallback@example.com', null], ['invalid-primary', 'invalid_email'],
 ]);
}

async function admitReviewedSapRows(t) {
 const {r, cookie} = await ownerInstall(t);
 const initialMail = (await r.mails()).length;
 const batchId = await staged(r, cookie, file);
 const batch = await r.db.prepare('SELECT source_system, format, export_date FROM auth_import_batches WHERE id=?').bind(batchId).first();
 assert.deepEqual(batch, {source_system: 'sap', format: 'csv', export_date: '2026-10-11'});

 const rows = await review(r, cookie, batchId);
 assert.equal(rows.length, 14);
 const ines = byEmail(rows, email);
 assert.deepEqual([ines.sourceId, ines.displayName, ines.disabled, ines.groups, ines.selected], [
  '34d86a18-9187-41bd-9e0b-cc7f34f00831', 'Inés "Ness" Martín, Jr.', false, ['Department Research, Development & Quality'], true,
 ]);
 const celine = byEmail(rows, 'celine@meridian.example.com');
 assert.equal(celine.displayName, 'Céline Nguyễn');
 assert.equal(byEmail(rows, 'mei@meridian.example.com').displayName, '王 美');
 assert.equal(byEmail(rows, 'mei.alt@meridian.example.com'), undefined);
 const pat = byEmail(rows, 'pat@meridian.example.com');
 assert.equal(pat.displayName, null);
 assert.deepEqual(pat.groups, []);
 assert.doesNotMatch(JSON.stringify(rows), /EID00831|20240901000000Z|20261030235959Z/);
 for (const row of [celine, byEmail(rows, 'nadia@meridian.example.com')]) {
  assert.deepEqual([row.disabled, row.reasons, row.selected], [true, ['disabled_at_source'], false]);
 }
 for (const row of rows.slice(3, 5)) {
  assert.deepEqual(row.reasons, ['invalid_email']);
  assert.equal(row.admittable, false);
 }
 assert.equal(rows[3].email, null);
 for (const row of rows.slice(5, 8)) {
  assert.deepEqual(row.reasons, ['duplicate_in_file']);
  assert.equal(row.selected, false);
 }
 assert.equal(rows[5].email, rows[6].email);

 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 1);
 const first = await admit(r, cookie, batchId, [ines.idx, rows[3].idx, rows[4].idx]);
 assert.equal(first.status, 200);
 assert.equal((await first.json()).admitted, 1);
 const person = await r.db.prepare('SELECT display_name, role, status FROM oa_operators WHERE email=?').bind(email).first();
 assert.deepEqual(person, {display_name: ines.displayName, role: 'member', status: 'invited'});

 const repeated = await stage(r, cookie, file);
 assert.equal(repeated.status, 200);
 assert.deepEqual(await repeated.json(), {batchId, duplicate: true});
 assert.equal((await (await admit(r, cookie, batchId, [ines.idx])).json()).admitted, 0);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM auth_import_batches'), 1);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM auth_import_rows'), rows.length);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 2);
 assert.equal((await r.mails()).length, initialMail);
}

async function admitSapIdOnce(t) {
 const {r, cookie} = await ownerInstall(t);
 const sourceId = '34d86a18-9187-41bd-9e0b-cc7f34f00831';
 const firstRow = `TRUE,EID00831,first@example.com,${sourceId}`;
 const secondRow = `TRUE,EID00831,second@example.com,${sourceId}`;
 async function stageRows(...rows) {
  const text = ['active,userName,emails[0].value,id', ...rows].join('\n');
  const response = await stage(r, cookie, file, {text});
  assert.equal(response.status, 201);
  return (await response.json()).batchId;
 }

 const conflicting = await stageRows(firstRow, secondRow, ',EID00832,unknown@example.com,');
 const rows = await review(r, cookie, conflicting);
 for (const row of rows.slice(0, 2)) {
  assert.deepEqual([row.reasons, row.admittable, row.selected], [['conflicting_source_id'], false, false]);
 }
 assert.deepEqual([rows[2].reasons, rows[2].admittable, rows[2].selected], [['unconfirmed_source_status'], true, false]);
 assert.equal((await (await admit(r, cookie, conflicting, [0, 1])).json()).admitted, 0);

 const first = await stageRows(firstRow);
 const second = await stageRows(secondRow);
 const results = await Promise.all([admit(r, cookie, first, [0]), admit(r, cookie, second, [0])]);
 for (const response of results) assert.equal(response.status, 200);
 const outcomes = await Promise.all(results.map(response => response.json()));
 assert.equal(outcomes[0].admitted + outcomes[1].admitted, 1);
 const losingBatch = outcomes[0].admitted ? second : first;
 assert.deepEqual(outcomes.find(outcome => outcome.admitted === 0).skipped[0].reasons, ['existing_source_id']);
 assert.deepEqual((await review(r, cookie, losingBatch))[0].reasons, ['existing_source_id']);
 assert.equal(await count(r, 'SELECT count(*) AS n FROM oa_operators'), 2);
}

async function isolateSapAdmissions(t) {
 const {r, cookie} = await ownerInstall(t);
 async function employer(name) {
  const response = await r.call('/api/auth/organizations/create', post({name}, cookie));
  assert.equal(response.status, 201);
  const {id} = await response.json();
  const client = {
   origin: r.origin,
   mails: () => r.mails(),
   call: (path, options) => r.call(`/org/${id}${path}`, options),
  };
  const session = await register(client, await emailSession(client, 'owner@example.com'));
  return {client, cookie: session.cookie};
 }

 const meridian = await employer('Meridian Studio');
 const juniper = await employer('Juniper Studio');
 const meridianBatch = await staged(meridian.client, meridian.cookie, file);
 assert.equal((await stage(juniper.client, meridian.cookie, file)).status, 401);
 assert.deepEqual(await review(juniper.client, juniper.cookie, meridianBatch), []);
 assert.equal((await admit(juniper.client, juniper.cookie, meridianBatch, [0])).status, 404);

 const juniperBatch = await staged(juniper.client, juniper.cookie, file);
 assert.notEqual(juniperBatch, meridianBatch);
 const admitted = await admit(meridian.client, meridian.cookie, meridianBatch, [0]);
 assert.equal(admitted.status, 200);
 assert.equal((await admitted.json()).admitted, 1);
 assert.equal(byEmail(await review(juniper.client, juniper.cookie, juniperBatch), email).status, 'staged');
 const people = await juniper.client.call('/api/auth/people', {cookie: juniper.cookie});
 assert.equal(people.status, 200);
 assert.equal(byEmail(await people.json(), email), undefined);
 const juniperAdmission = await admit(juniper.client, juniper.cookie, juniperBatch, [0]);
 assert.equal(juniperAdmission.status, 200);
 assert.equal((await juniperAdmission.json()).admitted, 1);
}
