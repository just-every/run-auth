import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ownerInstall,stage,staged,review,byEmail,count,table,post,fixture,admit} from './move-in-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';

const ADA='ada@northwind.example.com',GRACE='grace@northwind.example.com',MOLLY='molly@northwind.example.com';
// Every source reads into the same staged shape.
async function expectSource(t,files,expected) {
 const {r,cookie}=await ownerInstall(t);
 for(const file of files) {
  const response=await stage(r,cookie,file);assert.equal(response.status,201,`${file}: ${await response.clone().text()}`);
  const {batchId,source}=await response.json();assert.equal(source,expected.system,file);
  const rows=await review(r,cookie,batchId);
  assert.deepEqual(rows.map(row=>row.email),[ADA,GRACE,MOLLY],file);
  assert.deepEqual(rows.map(row=>row.displayName),expected.names??['Ada Lovelace','Grace Hopper','Mary Jackson'],file);
  assert.deepEqual(rows.map(row=>row.disabled),expected.disabled[file]??expected.disabled.all,file);
  assert.ok(rows.every(row=>expected.ids?typeof row.sourceId==='string'&&row.sourceId.length>0:row.sourceId===null),`${file}: source ids`);
  if(expected.context)assert.deepEqual(rows[0].groups,[expected.context],file);
  const batch=await r.db.prepare('SELECT * FROM auth_import_batches WHERE id=?').bind(batchId).first();
  assert.equal(batch.source_system,expected.system);assert.equal(batch.export_date,'2026-10-11');assert.equal(batch.file_name,file);
  if(expected.verify)await expected.verify(rows);
 }
}

test('Google Workspace JSON export stages through the route',t=>expectSource(t,['google-users.json'],{system:'google',ids:true,context:'Org unit /Engineering',disabled:{all:[false,true,true]}}));
test('Microsoft Entra CSV stages through the route',t=>expectSource(t,['entra-users.csv'],{system:'microsoft',ids:true,context:'Department Engineering',disabled:{all:[false,true,false]}}));
test('Auth0 CSV and NDJSON exports stage through the route',t=>expectSource(t,['auth0-users.csv','auth0-users.ndjson'],{system:'auth0',ids:true,
 disabled:{'auth0-users.csv':[false,true,false],'auth0-users.ndjson':[false,true,null]},
 verify:rows=>assert.deepEqual(rows.map(row=>row.sourceId),['auth0|64f0000000000000000000a1','google-oauth2|10000000000000000002','auth0|64f0000000000000000000a3'])}));
test('Okta Users API list stages through the route',t=>expectSource(t,['okta-users.json'],{system:'okta',ids:true,context:'Department Engineering',disabled:{all:[false,true,false]}}));

test('Okta bundle previews every source assignment without changing live access',async t=>{
 const {r,cookie}=await ownerInstall(t);
 await r.person('existing','existing@northwind.example.com');
 await r.db.prepare("INSERT INTO auth_groups(id,name,created_by,created_at) VALUES('live','Engineering <review>','owner',?)").bind(r.now).run();
 await r.db.prepare("INSERT INTO auth_group_members(group_id,person_id,added_by,added_at) VALUES('live','existing','owner',?)").bind(r.now).run();
 const app=await r.call('/api/auth/company-apps/create',post({name:'Work portal',entityId:'https://portal.example.com',acsUrl:'https://portal.example.com/acs'},cookie));
 assert.equal(app.status,201);
 const {id:appId}=await app.json();
 assert.equal((await r.call('/api/auth/company-apps/assign',post({appId,principalType:'group',principalId:'live'},cookie))).status,200);
 await r.db.prepare("INSERT INTO auth_clients(id,name,origin,sector_id,redirect_uris,jwks,source,created_at) VALUES('live-client','Live link','https://portal.example.com','live-sector','[]','{}','static',?)").bind(r.now).run();
 await r.db.prepare("INSERT INTO auth_grants(client_id,person_id,created_at) VALUES('live-client','existing',?)").bind(r.now).run();
 const liveTables=['oa_operators','auth_groups','auth_group_members','auth_apps','auth_app_assignments','auth_oidc_clients','auth_grants','auth_role_grants'];
 const live=()=>Promise.all(liveTables.map(name=>table(r,name)));
 const before=await live();
 const name='okta-migration.json',text=await fixture(name),bundle=JSON.parse(text);
 const blocked=await stage(r,null,name,{text});
 assert.equal(blocked.status,401);
 const invalid=await stage(r,cookie,name,{text:JSON.stringify({...bundle,appGroups:[{appId:'0oaSaml',groups:[{id:'00gEngineering\n'}]}]})});
 assert.equal(invalid.status,400);
 assert.equal((await invalid.json()).error,'invalid_okta_bundle');
 assert.equal(await count(r,'SELECT count(*) AS n FROM auth_import_batches'),0);
 const batchId=await staged(r,cookie,name),url='/api/auth/move-in?batch='+batchId;
 assert.equal((await r.call(url)).status,401);
 const readBatch=async()=>{
  const response=await r.call(url,{cookie});
  assert.equal(response.status,200);
  return response.json();
 };
 const {rows,oktaPreview:preview}=await readBatch();
 assert.deepEqual(preview.groups.map(group=>group.id),bundle.groups.map(group=>group.id));
 assert.deepEqual(preview.apps.map(app=>[app.id,app.reasons]),[
  ['0oaSaml',[]],['0oaSwa',['unsupported_app']],['0oaOidc',[]],['0oaUnused',['unsupported_app']],
 ]);
 assert.deepEqual(preview.assignments.map(({kind,from,to,reasons})=>[kind,from.id,to.id,reasons]),[
  ['group_member','00uAda','00gEngineering',[]],
  ['group_member','00uada','00gEngineering',['missing_user']],
  ['group_member','00uGrace','00gEngineering',['disabled_at_source']],
  ['group_member','00uConflict','00gEngineering',['existing_person']],
  ['group_member','00uDuplicate','00gEngineering',['ambiguous_user']],
  ['group_member','00uAda','00gMissing',['missing_group']],
  ['group_member','00uAda','00gDuplicate',['ambiguous_group']],
  ['app_user','00uAda','0oaSaml',[]],
  ['app_user','00uGrace','0oaSaml',['disabled_at_source','inherited_assignment']],
  ['app_user','00uAda','0oaSwa',['unsupported_app']],
  ['app_user','00uAda','0oaOidc',['duplicate_assignment','unknown_assignment_scope']],
  ['app_user','00uAda','0oaOidc',['duplicate_assignment']],
  ['app_group','00gEngineering','0oaSaml',[]],
  ['app_group','00gMissing','0oaSaml',['missing_group']],
  ['app_group','00gEveryone','0oaMissing',['source_managed_group','missing_app']],
 ]);
 assert.deepEqual(preview.assignments[0].from,{id:'00uAda',label:'Ada Lovelace',rowIndex:0,reasons:[]});
 assert.equal(preview.assignments[0].to.label,'Engineering <review>');
 assert.equal(preview.assignments[8].scope,'GROUP');
 assert.equal(preview.assignments[10].scope,null,'malformed scope does not become a direct assignment');
 assert.equal(preview.assignments[12].priority,0);
 assert.equal(preview.assignments[13].priority,1);
 assert.deepEqual(preview.omittedFields,{users:1,apps:1,groupMembers:1,appUsers:2,appGroups:1});
 assert.ok(rows.filter(row=>row.sourceId==='00uDuplicate').every(row=>!row.admittable&&row.reasons.includes('duplicate_source_id')));
 const snapshot=await r.db.prepare('SELECT snapshot FROM auth_import_okta WHERE batch_id=?').bind(batchId).first('snapshot');
 assert.ok(!snapshot.includes('unneeded-source-field'));
 assert.ok(!snapshot.includes('unreviewed-'));
 assert.ok(!snapshot.includes('ada@northwind.example.com'));
 const duplicate=await stage(r,cookie,name);
 assert.deepEqual(await duplicate.json(),{batchId,duplicate:true});
 assert.equal(await count(r,'SELECT count(*) AS n FROM auth_import_okta'),1);
 assert.equal((await admit(r,cookie,batchId,[3,4])).status,200);
 assert.deepEqual(await live(),before);

 const admitted=await admit(r,cookie,batchId,[0]);
 assert.equal((await admitted.json()).admitted,1);
 const afterAdmission=await readBatch(),personId=afterAdmission.rows[0].personId;
 assert.deepEqual(afterAdmission.oktaPreview.assignments[0].from.reasons,[]);
 await r.db.prepare('UPDATE oa_operators SET email=? WHERE email=?').bind('renamed@northwind.example.com',ADA).run();
 await r.person('replacement',ADA);
 assert.deepEqual((await readBatch()).oktaPreview.assignments[0].from.reasons,['existing_person']);

 const separate=await stage(r,cookie,name,{text:text.replaceAll(ADA,'independent@northwind.example.com')});
 assert.equal(separate.status,201);
 const {batchId:separateId}=await separate.json();
 const erase=async(path,data)=>{
  const response=await r.call('/api/auth/erasure/'+path,post(data,cookie));
  assert.equal(response.status,200);
  return response.json();
 };
 await erase('policy',{confirm:true,automaticDeletion:false,honorLegalHolds:true});
 const erasure=await erase('preview',{kind:'person',target:personId});
 const {receipt}=await erase('confirm',{previewId:erasure.id,confirmation:'ERASE',destinations:[]});
 assert.equal(receipt.stores.find(store=>store.store==='auth_import_okta').deleted,1);
 assert.equal((await readBatch()).oktaPreview,null);
 assert.equal(await count(r,'SELECT count(*) AS n FROM auth_import_okta WHERE batch_id=?',separateId),1);
 assert.equal(await count(r,"SELECT count(*) AS n FROM oa_operators WHERE id='replacement'"),1);
});

test('Okta preview batches are private to each company',async t=>{
 const {r,cookie}=await ownerInstall(t);
 const created=await r.call('/api/auth/organizations/create',post({name:'Isolated employer'},cookie));
 assert.equal(created.status,201);
 const {id}=await created.json(),company={
  origin:r.origin,
  get now(){return r.now;},
  mails:()=>r.mails(),
  call:(path,options)=>r.call('/org/'+id+path,options),
 };
 const {cookie:companyCookie}=await register(company,await emailSession(company,'owner@example.com'));
 const filename='okta-migration.json';
 const mainBatch=await staged(r,cookie,filename),companyBatch=await staged(company,companyCookie,filename);
 assert.notEqual(mainBatch,companyBatch);
 for(const [viewer,session,own,foreign] of [[r,cookie,mainBatch,companyBatch],[company,companyCookie,companyBatch,mainBatch]]) {
  const get=async id=>(await viewer.call('/api/auth/move-in?batch='+id,{cookie:session})).json();
  const visible=await get(own),hidden=await get(foreign);
  assert.equal(visible.oktaPreview.assignments.length,15);
  assert.deepEqual(hidden.batches.map(batch=>batch.id),[own]);
  assert.equal(hidden.batch,null);
  assert.equal(hidden.oktaPreview,undefined);
 }
});
test('JumpCloud CSV and JSON exports stage through the route',t=>expectSource(t,['jcuserlist_20261011.csv','jcuserlist_20261011.json'],{system:'jumpcloud',ids:true,context:'Department Engineering',disabled:{all:[false,true,false]}}));

// The Google CSV fixture carries an unconfirmed Status column marking Grace suspended: it is read as absent.
test('Google Workspace CSV export stages through the route without a source id or disabled state',t=>expectSource(t,['google-users.csv'],{system:'google',ids:false,context:'Org unit /Engineering',
 names:['Ada Lovelace','Grace Hopper','Mary "Molly" Jackson'],disabled:{all:[null,null,null]},verify:rows=>assert.ok(!byEmail(rows,GRACE).reasons.includes('disabled_at_source'))}));

test('hostile files: formula cells, bad addresses, duplicates, lookalike domains, oversize and unknown files',async t=>{
 const {r,cookie}=await ownerInstall(t),rows=await review(r,cookie,await staged(r,cookie,'hostile-entra.csv'));
 const reasons=Object.fromEntries(rows.map(row=>[row.sourceId.slice(-2),row.reasons]));
 assert.deepEqual(reasons['01'],['formula_text'],'formula name is flagged and starts unselected');
 assert.equal(rows[0].selected,false);assert.equal(rows[0].admittable,true);
 for(const id of ['02','03'])assert.deepEqual(reasons[id],['invalid_email','formula_text'],`row ${id}: an address starting with + or - is refused and its formula name flagged`);
 assert.deepEqual(reasons['04'],['invalid_email'],'a row without a valid address is refused');
 for(const id of ['05','06','07'])assert.deepEqual(reasons[id],['duplicate_in_file'],`row ${id}: case and plus-address duplicates are flagged`);
 assert.equal(rows[4].email,rows[5].email,'mixed-case duplicates fold to one address');
 assert.deepEqual(reasons['08'],['refused_domain'],'lookalike Unicode domain is refused');
 assert.ok(rows.filter(row=>!row.admittable).every(row=>!row.selected));
 const people=await table(r,'oa_operators'),batches=await count(r,'SELECT count(*) AS n FROM auth_import_batches');
 const large=await stage(r,cookie,'big.csv',{text:'userPrincipalName,objectId,mail\n'+'x'.repeat(1024*1024)});
 assert.equal(large.status,413);assert.equal((await large.json()).error,'file_too_large');
 const unknown=await stage(r,cookie,'other.csv',{text:'Name,Address\nAda,ada@northwind.example.com\n'});
 assert.equal(unknown.status,400);const refusal=await unknown.json();assert.equal(refusal.error,'file_not_recognised');assert.ok(refusal.message.length>0);
 const broken=await stage(r,cookie,'broken.json',{text:'[{"primaryEmail":'});assert.equal(broken.status,400);
 const wide=await stage(r,cookie,'wide.csv',{text:['userPrincipalName,objectId,mail',...Array.from({length:300},(_,i)=>'extra'+i)].join(',')+'\nada@northwind.example.com,1,ada@northwind.example.com\n'});
 assert.equal(wide.status,400);assert.equal((await wide.json()).error,'too_many_columns','a file far wider than any export is refused before its rows are read');
 assert.equal(await count(r,'SELECT count(*) AS n FROM auth_import_batches'),batches,'refused files stage nothing');
 assert.deepEqual(await table(r,'oa_operators'),people);
});

test('staging is separate from people: no person, grant, session or mail, one activity entry, and a repeat upload adds nothing',async t=>{
 const {r,cookie}=await ownerInstall(t);
 const before={people:await table(r,'oa_operators'),grants:await table(r,'auth_grants'),sessions:await table(r,'auth_sessions'),mail:(await r.mails()).length,activity:await table(r,'auth_activity')};
 const first=await stage(r,cookie,'google-30.json');assert.equal(first.status,201);const {batchId}=await first.json();
 assert.deepEqual(await table(r,'oa_operators'),before.people);assert.deepEqual(await table(r,'auth_grants'),before.grants);
 assert.deepEqual(await table(r,'auth_sessions'),before.sessions);assert.equal((await r.mails()).length,before.mail);
 const activity=await table(r,'auth_activity');assert.equal(activity.length,before.activity.length+1);
 assert.deepEqual({event:activity.at(-1).event,subject:activity.at(-1).subject_id,actor:activity.at(-1).actor_id},{event:'move_in_staged',subject:batchId,actor:'owner'});
 const listed=await(await r.call('/api/auth/people',{cookie})).json();assert.deepEqual(listed.map(p=>p.email),['owner@example.com'],'staged rows are on no People list');
 const again=await stage(r,cookie,'google-30.json');assert.equal(again.status,200);assert.deepEqual(await again.json(),{batchId,duplicate:true});
 assert.equal(await count(r,'SELECT count(*) AS n FROM auth_import_rows'),30);assert.equal((await table(r,'auth_activity')).length,activity.length);
 // A staged row can sign in to nothing and receives no mail: a sign-in request for it is the uniform unknown-address answer.
 const mail=(await r.mails()).length;
 const requested=await r.call('/auth/identity/email/request',post({email:'amara.okafor@northwind.example.com'}));assert.equal(requested.status,202);
 assert.equal((await r.mails()).length,mail);assert.deepEqual(await table(r,'oa_operators'),before.people);
});

test('review flags every conflict class; disabled-at-source rows start unselected and groups stay context',async t=>{
 const {r,cookie}=await ownerInstall(t);
 await r.db.prepare("INSERT INTO oa_operators(id,email,display_name,role,status,version,created_at) VALUES('existing','existing@northwind.example.com','Esme','member','active',1,?)").bind(r.now).run();
 const rows=await review(r,cookie,await staged(r,cookie,'google-30.json'));
 const of=email=>byEmail(rows,email);
 assert.deepEqual(of('amara.okafor@northwind.example.com').reasons,[]);assert.equal(of('amara.okafor@northwind.example.com').selected,true);
 assert.deepEqual(of('owner@example.com').reasons,['owner_address']);
 assert.deepEqual(of('existing@northwind.example.com').reasons,['existing_person']);
 assert.deepEqual(rows.filter(row=>row.email==='sam.lee@northwind.example.com').map(row=>row.reasons),[['duplicate_in_file'],['duplicate_in_file']]);
 for(const email of ['left.company@northwind.example.com','archived.person@northwind.example.com'])assert.deepEqual([of(email).reasons,of(email).selected,of(email).admittable],[['disabled_at_source'],false,true]);
 assert.deepEqual(rows.find(row=>row.displayName==='Pat Lookalike').reasons,['refused_domain']);
 assert.deepEqual(rows.find(row=>row.displayName==='No Address').reasons,['invalid_email']);
 assert.equal(rows.filter(row=>row.reasons.length===0).length,22);
 assert.deepEqual(of('chen.wei@northwind.example.com').groups,['Org unit /Engineering']);
});
