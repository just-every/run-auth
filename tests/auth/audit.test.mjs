import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ownerInstall,passkeyPerson,post} from './agents-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';
import {scimServer} from './scim-server.mjs';

const read=async(r,path,cookie)=>{const response=await r.call(path,{cookie});assert.equal(response.status,200,await response.clone().text());return response.json();};
async function plan(r,cookie,data) {
 const response=await r.call('/api/auth/roles/preview',post(data,cookie));assert.equal(response.status,200,await response.clone().text());
 const preview=await response.json(),applied=await r.call('/api/auth/roles/apply',post({previewId:preview.previewId},cookie));assert.equal(applied.status,200,await applied.clone().text());return preview.plan;
}

test('a scoped Activity investigation correlates a denied OIDC sign-in with assignment changes and the latest real SCIM outcome',async t=>{
 const {r,owner}=await ownerInstall(t),scim=await scimServer(t);
 r.scimServer=scim.url;
 const auditor=await passkeyPerson(r,'auditor','audit-investigator@example.com','member');
 await r.person('worker','investigated-worker@example.com');await r.person('other','other-worker@example.com');
 const worker=await emailSession(r,'investigated-worker@example.com'),other=await emailSession(r,'other-worker@example.com');
 const command=async(client,cookie,path,data,status=200)=>{
  const response=await client.call('/api/auth/'+path,post(data,cookie));assert.equal(response.status,status,await response.clone().text());return response.json();
 };
 const redirect='https://expenses.example.com/callback';
 const create=(client,cookie)=>command(client,cookie,'oidc-apps/create',{name:'Expense reporting',authMethod:'client_secret_basic',redirectUris:redirect},201);
 const app=await create(r,owner.cookie),otherApp=await create(r,owner.cookie);
 const resources={view:{people:['worker'],apps:[app.id]},edit:{}};
 await plan(r,owner.cookie,{kind:'grant',personId:'auditor',roleId:'auditor',resources});

 await command(r,owner.cookie,'provisioning/connect',{appId:app.id,baseUrl:'https://scim.example.com/scim/v2',token:scim.token},201);
 const target={appId:app.id,principalType:'person',principalId:'worker'};
 await command(r,owner.cookie,'company-apps/assign',{...target,role:'submitter'});
 const remote=[...scim.users.values()].find(user=>user.externalId==='worker');assert.ok(remote?.active);
 const base='/api/auth/audit',pair='?'+new URLSearchParams({person:'worker',app:app.id});
 const assigned=await read(r,base+pair,auditor.cookie);
 assert.deepEqual(assigned.investigation.assignment,{source:'direct',role:'submitter'});
 assert.equal(assigned.investigation.scim.operation,'create');
 r.now+=1000;scim.fail(1,503);
 await command(r,owner.cookie,'company-apps/unassign',target);
 const pending=await read(r,base+pair,auditor.cookie);
 assert.equal(pending.investigation.scim.state,'pending');assert.equal(pending.investigation.scim.httpStatus,503);
 assert.equal(pending.investigation.scim.verifiedAt,null);assert.equal(remote.active,true);
 r.now+=31000;await r.call('/',{action:'maintain'});assert.equal(remote.active,false);
 assert.ok(scim.log.some(entry=>entry.method==='GET'&&entry.path.endsWith('/Users/'+remote.id)));

 const deny=async(client,app,cookie)=>{
  const query=new URLSearchParams({client_id:app.clientId,redirect_uri:redirect,response_type:'code',scope:'openid',state:'private-rp-state',nonce:'private-rp-nonce'});
  const response=await client.call('/oidc/authorize?'+query,{cookie});assert.equal(response.status,302,await response.clone().text());
  const result=new URL(response.headers.get('location'));
  assert.equal(result.searchParams.get('error'),'access_denied');assert.equal(result.searchParams.has('code'),false);
 };
 await deny(r,app,worker);await deny(r,app,other);await deny(r,otherApp,worker);
 const first=await read(r,base+pair+'&limit=1',auditor.cookie);
 assert.equal(first.total,3);assert.ok(first.nextCursor);
 assert.equal(first.events[0].denialReason,'no_effective_assignment');
 assert.equal(first.events[0].detail,undefined);
 assert.deepEqual(first.investigation,{assignment:null,scim:{state:'verified',operation:'deactivate',eventAt:pending.investigation.scim.eventAt,dispatchedAt:pending.investigation.scim.dispatchedAt,verifiedAt:r.now,httpStatus:null}});
 let page=first;
 for(const event of ['app_unassigned','app_assigned']) {
  page=await read(r,base+pair+'&limit=1&cursor='+encodeURIComponent(page.nextCursor),auditor.cookie);
  assert.equal(page.total,3);assert.equal(page.events[0].event,event);
 }
 assert.equal(page.nextCursor,null);
 const scoped=await read(r,base+'?event=oidc_refused_unassigned',auditor.cookie);
 assert.deepEqual(scoped.events.map(event=>event.eventId),[first.events[0].eventId]);
 for(const value of [scim.token,remote.id,'private-rp-state','private-rp-nonce'])assert.ok(!JSON.stringify(first).includes(value));
 for(const query of ['?person=other&app='+app.id,'?person=worker&app='+otherApp.id])assert.equal((await r.call(base+query,{cookie:auditor.cookie})).status,403);
 assert.equal((await r.call(base+pair+'&app='+app.id,{cookie:auditor.cookie})).status,400);
 const ownerPage=await read(r,base+pair+'&limit=1',owner.cookie);
 assert.equal((await r.call(base+pair.replace(app.id,otherApp.id)+'&limit=1&cursor='+encodeURIComponent(ownerPage.nextCursor),{cookie:owner.cookie})).status,409);

 const org=await command(r,owner.cookie,'organizations/create',{name:'Separate employer'},201);
 const isolated={origin:r.origin,get now(){return r.now;},mails:()=>r.mails(),call:(path,options)=>r.call('/org/'+org.id+path,options)};
 const orgOwner=await register(isolated,await emailSession(isolated,'owner@example.com'));
 const orgApp=await create(isolated,orgOwner.cookie);
 await deny(isolated,orgApp,orgOwner.cookie);
 const orgDenials=await read(isolated,base+'?event=oidc_refused_unassigned',orgOwner.cookie);
 assert.equal(orgDenials.total,1);assert.equal(orgDenials.events[0].subject_id,orgApp.id);
 const rootDenials=await read(r,base+'?event=oidc_refused_unassigned',owner.cookie);
 assert.equal(rootDenials.total,3);assert.ok(rootDenials.events.every(event=>event.eventId.startsWith('root:')&&event.subject_id!==orgApp.id));
 const foreign=await read(isolated,base+pair,orgOwner.cookie);
 assert.equal(foreign.total,0);assert.equal(foreign.investigation,undefined);
 assert.equal((await isolated.call(base+pair,{cookie:auditor.cookie})).status,401);
 // Separately scoped grants must never combine into authority for a pair.
 await plan(r,owner.cookie,{kind:'grant',personId:'auditor',roleId:'auditor',resources:{view:{people:['other']},edit:{}}});
 await plan(r,owner.cookie,{kind:'grant',personId:'auditor',roleId:'auditor',resources:{view:{apps:[otherApp.id]},edit:{}}});
 assert.equal((await read(r,base+'?event=oidc_refused_unassigned',auditor.cookie)).total,1);
 assert.equal((await r.call(base+'?person=worker&app='+otherApp.id,{cookie:auditor.cookie})).status,403);
 await command(r,owner.cookie,'directory/edit',{personId:'worker',email:'renamed-worker@example.com'});
 assert.equal((await read(r,base+pair,auditor.cookie)).total,3,'stable assignment history still belongs to the same person after an email change');
 const silent=new URLSearchParams({client_id:app.clientId,redirect_uri:redirect,response_type:'code',scope:'openid',prompt:'none',max_age:'1'});
 const freshWorker=await emailSession(r,'renamed-worker@example.com');r.now+=3000;
 const expired=await r.call('/oidc/authorize?'+silent,{cookie:freshWorker});
 assert.equal(new URL(expired.headers.get('location')).searchParams.get('error'),'login_required');
 assert.equal((await read(r,base+pair+'&event=oidc_sign_in_denied',auditor.cookie)).events[0].denialReason,'fresh_sign_in_required');
 const selected=await read(r,base+pair+'&denial='+first.events[0].id+'&limit=1',auditor.cookie);
 assert.equal(selected.total,3);
 assert.deepEqual(selected.events,first.events,'the selected denial starts the timeline even after another denial');
 const earlier=await read(r,base+pair+'&denial='+first.events[0].id+'&limit=1&cursor='+encodeURIComponent(selected.nextCursor),auditor.cookie);
 assert.equal(earlier.events[0].event,'app_unassigned');
 assert.equal((await r.call(base+pair+'&denial='+earlier.events[0].id,{cookie:auditor.cookie})).status,400);
 assert.equal((await r.call(base+pair.replace(app.id,otherApp.id)+'&denial='+first.events[0].id,{cookie:owner.cookie})).status,400);
 const exported=await read(r,base+'/export'+pair+'&denial='+first.events[0].id,owner.cookie);
 assert.equal(exported.events[0].denialReason,'no_effective_assignment');
 assert.equal(exported.investigation,undefined,'native audit export releases historical events');
});

test('interactive audit finds twelve-month sign-ins and reconciles a frozen authorized set beyond the old cap across restart and concurrent appends',async t=>{
 const {r,owner}=await ownerInstall(t),now=r.now;
 await r.person('worker','synthetic-auth-1@example.com');
 const old=new Date(now);old.setUTCFullYear(old.getUTCFullYear()-1);r.now=old.getTime();await emailSession(r,'synthetic-auth-1@example.com');r.now=now;
 const historical=await read(r,'/api/auth/audit?person=worker&event=email_confirmed&from='+old.getTime()+'&to='+old.getTime(),owner.cookie);
 assert.equal(historical.total,1);assert.equal(historical.events[0].created_at,old.getTime());
 assert.equal((await read(r,'/api/auth/retention',owner.cookie)).policy.configured,false);
 const expected=[];
 for(let start=0;start<1105;start+=100) {
  const batch=Array.from({length:Math.min(100,1105-start)},()=>r.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) VALUES('owner','person_invited','worker',?) RETURNING id").bind(now-1000));
  const results=await r.db.batch(batch);expected.push(...results.map(result=>result.results[0].id));
 }
 const base='/api/auth/audit?person=worker&event=person_invited&limit=100&from='+(now-2000)+'&to='+now;
 let page=await read(r,base,owner.cookie);assert.equal(page.total,1105);assert.equal(page.events.length,100);
 r.now+=15*60000;assert.equal((await r.call(base+'&cursor='+encodeURIComponent(page.nextCursor),{cookie:owner.cookie})).status,410);
 assert.equal((await read(r,base,owner.cookie)).total,1105,'a new read needs current authority without fresh email write proof');r.now=now;
 const rolePage=await read(r,base.replace('/api/auth/audit','/api/auth/roles/audit'),owner.cookie);
 assert.equal(rolePage.total,1105);assert.deepEqual(rolePage.events,page.events);assert.ok(rolePage.nextCursor);
 const exportBase=base.replace('/api/auth/audit','/api/auth/audit/export');
 let exported=await read(r,exportBase,owner.cookie);assert.equal(exported.total,1105);
 assert.deepEqual(exported.events,page.events);assert.ok(exported.exportOperationId);
 assert.equal((await r.call(exportBase+'&cursor='+encodeURIComponent(page.nextCursor),{cookie:owner.cookie})).status,409,'a view cursor never authorizes export');
 const first=page.events[0].eventId,ids=page.events.map(e=>e.id),eventIds=page.events.map(e=>e.eventId);
 await r.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) VALUES('owner','person_invited','worker',?)").bind(now-1000).run();
 await r.restart();
 assert.equal((await r.call(base+'&cursor='+encodeURIComponent(page.nextCursor)+'x',{cookie:owner.cookie})).status,400);
 assert.equal((await r.call(base.replace('limit=100','limit=99')+'&cursor='+encodeURIComponent(page.nextCursor),{cookie:owner.cookie})).status,409);
 while(page.nextCursor) {
  page=await read(r,base+'&cursor='+encodeURIComponent(page.nextCursor),owner.cookie);
  assert.equal(page.total,1105);ids.push(...page.events.map(e=>e.id));eventIds.push(...page.events.map(e=>e.eventId));
 }
 assert.deepEqual(ids,expected.reverse());assert.equal(new Set(eventIds).size,1105);
 const exportedIds=exported.events.map(e=>e.id);
 while(exported.nextCursor) {
  exported=await read(r,exportBase+'&cursor='+encodeURIComponent(exported.nextCursor),owner.cookie);
  assert.equal(exported.total,1105);exportedIds.push(...exported.events.map(e=>e.id));
 }
 assert.deepEqual(exportedIds,ids,'native export reconciles all retained events beyond the legacy role export cap');
 const receipts=(await r.db.prepare("SELECT detail FROM auth_activity_details d JOIN auth_activity a ON a.id=d.activity_id WHERE a.event='audit.export' ORDER BY a.id").all()).results.map(row=>JSON.parse(row.detail));
 assert.deepEqual(receipts.flatMap(receipt=>receipt.eventIds),eventIds);
 assert.ok(receipts.every(receipt=>receipt.total===1105&&receipt.asOf===now));
 r.now+=10*60000;
 assert.equal((await r.call(exportBase,{cookie:owner.cookie})).status,403,'export requires fresh email even while interactive read remains allowed');
 assert.equal((await r.call(base,{cookie:owner.cookie})).status,200);r.now=now;
 assert.equal((await read(r,base,owner.cookie)).total,1106);
 assert.equal((await r.call(base+'&cursor=bad',{cookie:owner.cookie})).status,400);
 assert.equal((await r.call(base+'&to=0',{cookie:owner.cookie})).status,400);
 const reread=await read(r,base,owner.cookie);assert.equal(reread.events[1].eventId,first);
 for(const query of ['limit=101','from=invalid','from=2&to=1','event=bad%20event'])assert.equal((await r.call('/api/auth/audit?'+query,{cookie:owner.cookie})).status,400);
});

test('interactive audit rechecks employer, person scope and revoked auditor authority without conferring directory or export writes',async t=>{
 const {r,owner}=await ownerInstall(t);
 const auditor=await passkeyPerson(r,'auditor','synthetic-auth-2@example.com','member');
 await r.person('inside','synthetic-auth-3@example.com');await r.person('outside','synthetic-auth-4@example.com');
 const groupResponse=await r.call('/api/auth/groups/create',post({name:'Audit scope'},owner.cookie));assert.equal(groupResponse.status,201);const group=await groupResponse.json();
 const appResponse=await r.call('/api/auth/company-apps/create',post({name:'Audit app',entityId:'https://audit.example.com',acsUrl:'https://audit.example.com/acs'},owner.cookie));assert.equal(appResponse.status,201);const app=await appResponse.json();
 const resources={view:{people:['inside'],groups:[group.id],apps:[app.id]},edit:{}};
 const granted=await plan(r,owner.cookie,{kind:'grant',personId:'auditor',roleId:'auditor',resources});
 for(const subject of ['inside','outside','inside'])await r.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) VALUES('owner','person_invited',?,?)").bind(subject,r.now).run();
 for(const personId of ['inside','outside']) {
  for(const action of ['assign','unassign'])assert.equal((await r.call('/api/auth/company-apps/'+action,post({appId:app.id,principalType:'person',principalId:personId},owner.cookie))).status,200);
  for(const action of ['add','remove'])assert.equal((await r.call('/api/auth/groups/'+action,post({groupId:group.id,personId},owner.cookie))).status,200);
 }
 const excludedGroup=await (await r.call('/api/auth/groups/create',post({name:'Excluded audit group'},owner.cookie))).json();
 for(const groupId of [group.id,excludedGroup.id])for(const action of ['assign','unassign'])assert.equal((await r.call('/api/auth/company-apps/'+action,post({appId:app.id,principalType:'group',principalId:groupId},owner.cookie))).status,200);
 for(const personId of ['inside','outside'])for(const action of ['add','remove'])assert.equal((await r.call('/api/auth/roles/group',post({groupId:group.id,personId,action},owner.cookie))).status,200);
 for(const event of ['app_assigned','app_unassigned','group_member_added','group_member_removed','roles.group.add','roles.group.remove']) {
  const unscoped=await read(r,'/api/auth/audit?event='+event,owner.cookie);
  const allowed=unscoped.events.filter(e=>{const detail=JSON.parse(e.detail);return detail.person==='synthetic-auth-3@example.com'||detail.personId==='inside'||detail.group==='Audit scope';}).map(e=>e.id);
  assert.equal(allowed.length,event.startsWith('app_')?2:1,'supported related targets exist');
  for(const door of ['/api/auth/audit','/api/auth/roles/audit','/api/auth/audit/export']) {
   let result=await read(r,door+'?event='+event+'&limit=1',auditor.cookie),ids=[];
   do {
    assert.equal(result.total,allowed.length,event+' excludes related resources from the count');assert.equal(result.events.length,1);ids.push(result.events[0].id);
    if(!result.nextCursor)break;
    result=await read(r,door+'?event='+event+'&limit=1&cursor='+encodeURIComponent(result.nextCursor),auditor.cookie);
   }while(true);
   assert.deepEqual(ids,allowed,event+' returns only the explicitly supported target set');
  }
 }
 const base='/api/auth/audit?event=person_invited&limit=1',page=await read(r,base,auditor.cookie);
 assert.equal(page.total,2);assert.deepEqual(page.events.map(e=>e.subject_id),['inside']);assert.equal(page.events[0].detail,undefined);assert.equal(page.events[0].actor_email,undefined);
 assert.equal((await r.call(base)).status,401);
 assert.equal((await r.call('/api/auth/audit/export')).status,401);
 const emailOnly=await emailSession(r,'synthetic-auth-2@example.com');assert.equal((await r.call(base,{cookie:emailOnly})).status,403,'interactive audit still requires hardware proof');
 assert.equal((await r.call('/api/auth/audit/export',{cookie:emailOnly})).status,403);
 assert.equal((await r.call('/api/auth/audit?person=outside',{cookie:auditor.cookie})).status,403);
 assert.equal((await r.call('/api/auth/activity',{cookie:auditor.cookie})).status,403,'legacy full-detail feed stays administrator only');
 assert.equal((await r.call('/api/auth/directory/edit',post({personId:'inside',set:{name:'Unauthorized'}},auditor.cookie))).status,403);
 assert.equal((await r.call('/api/auth/roles/profile',post({personId:'inside',set:{name:'Unauthorized'}},auditor.cookie))).status,403);
 assert.equal((await r.db.prepare("SELECT display_name FROM oa_operators WHERE id='inside'").first()).display_name,'inside');
 const custom=await plan(r,owner.cookie,{kind:'role',role:{name:'Read logs only',rank:9,permissions:['audit.view']}});
 const reader=await passkeyPerson(r,'reader','synthetic-auth-5@example.com','member');
 await plan(r,owner.cookie,{kind:'grant',personId:'reader',roleId:custom.role.id,resources});
 assert.equal((await r.call('/api/auth/roles/audit/export',{cookie:reader.cookie})).status,403,'interactive view never grants export');
 assert.equal((await r.call('/api/auth/audit/export',{cookie:reader.cookie})).status,403);
 assert.equal((await r.call('/api/auth/audit/export?person=outside',{cookie:auditor.cookie})).status,403);
 const exportPage=await read(r,base.replace('/api/auth/audit','/api/auth/audit/export'),auditor.cookie);
 assert.equal(exportPage.total,2);assert.equal(exportPage.events[0].detail,undefined);
 assert.equal(exportPage.events[0].subject_id,'inside');
 assert.ok(exportPage.nextCursor);
 const org=await (await r.call('/api/auth/organizations/create',post({name:'Separate employer'},owner.cookie))).json();assert.ok(org.id);
 const client={origin:r.origin,get now(){return r.now;},mails:()=>r.mails(),call:(path,options)=>r.call('/org/'+org.id+path,options)};
 const orgOwner=await register(client,await emailSession(client,'owner@example.com'));
 assert.equal((await client.call('/api/auth/audit',{cookie:owner.cookie})).status,401);
 assert.equal((await client.call('/api/auth/audit/export',{cookie:owner.cookie})).status,401);
 assert.equal((await client.call('/api/auth/audit/export?event=person_invited&limit=1&cursor='+encodeURIComponent(exportPage.nextCursor),{cookie:orgOwner.cookie})).status,409);
 assert.equal((await client.call(base+'&cursor='+encodeURIComponent(page.nextCursor),{cookie:orgOwner.cookie})).status,409);
 const orgPage=await read(client,'/api/auth/audit?event=person_invited',orgOwner.cookie);assert.equal(orgPage.total,0);
 const current=await read(r,base,auditor.cookie);
 await plan(r,owner.cookie,{kind:'revoke',grantId:granted.id});
 for(const path of [base,base+'&cursor='+encodeURIComponent(current.nextCursor),'/api/auth/roles/audit'])assert.equal((await r.call(path,{cookie:auditor.cookie})).status,403);
 const receiptsBefore=(await r.db.prepare("SELECT COUNT(*) AS n FROM auth_activity WHERE event='audit.export'").first()).n;
 for(const query of ['', '&cursor='+encodeURIComponent(exportPage.nextCursor)])assert.equal((await r.call(base.replace('/api/auth/audit','/api/auth/audit/export')+query,{cookie:auditor.cookie})).status,403);
 assert.equal((await r.db.prepare("SELECT COUNT(*) AS n FROM auth_activity WHERE event='audit.export'").first()).n,receiptsBefore,'refused exports have no successful receipt');
 const lostProof=await r.call('/api/auth/audit/export',{cookie:owner.cookie,factorRace:"UPDATE auth_sessions SET local_email_verified_at=0 WHERE person_id='owner'"});
 assert.equal(lostProof.status,409);assert.deepEqual(await lostProof.json(),{error:'role_authority_changed'});
 assert.equal((await r.db.prepare("SELECT COUNT(*) AS n FROM auth_activity WHERE event='audit.export'").first()).n,receiptsBefore,'loss of authority at receipt commit releases no export');
});

test('interactive audit preserves stable event IDs and opaque projections after real subject erasure',async t=>{
 const {r,owner}=await ownerInstall(t);
 const response=await r.call('/api/auth/directory/onboard',post({email:'synthetic-auth-6@example.com',name:'Morgan Synthetic',kind:'employee'},owner.cookie));assert.equal(response.status,201);const worker=await response.json();
 const before=await read(r,'/api/auth/audit?person='+worker.id,owner.cookie);assert.ok(before.events.some(e=>e.event==='person_onboarded'));
 const original=before.events.find(e=>e.event==='person_onboarded');
 const invited=await r.call('/api/auth/people/invite',post({email:'synthetic-auth-7@example.com',name:'Taylor Historical'},owner.cookie));assert.equal(invited.status,201);
 const invitationPerson=(await read(r,'/api/auth/people',owner.cookie)).find(p=>p.email==='synthetic-auth-7@example.com');assert.ok(invitationPerson);
 const invitation=(await read(r,'/api/auth/audit?event=person_invited',owner.cookie)).events.find(e=>e.subject_id==='synthetic-auth-7@example.com');assert.ok(invitation);
 for(const email of ['synthetic-auth-8@example.com','synthetic-auth-9@example.com']) {
  const edited=await r.call('/api/auth/directory/edit',post({personId:invitationPerson.id,email},owner.cookie));assert.equal(edited.status,200,await edited.clone().text());
 }
 const erasedIds=new Set([invitation.id,...(await read(r,'/api/auth/audit?person='+invitationPerson.id,owner.cookie)).events.map(e=>e.id)]);
 const replacement=await r.call('/api/auth/directory/onboard',post({email:'synthetic-auth-7@example.com',name:'Independent New Holder',kind:'employee'},owner.cookie));assert.equal(replacement.status,201);const replacementPerson=await replacement.json();
 const replacementIdentity=await register(r,await emailSession(r,'synthetic-auth-7@example.com'));
 const capturePath='/api/auth/audit/export?person='+invitationPerson.id+'&limit=1';
 const capture=await read(r,capturePath,owner.cookie);assert.ok(capture.nextCursor);
 const captureReceipt=(await r.db.prepare('SELECT detail FROM auth_role_operations WHERE id=?').bind(capture.exportOperationId).first()).detail;
 assert.equal(JSON.parse(captureReceipt).filters.person,invitationPerson.id);
 await r.call('/api/auth/erasure/policy',post({confirm:true,automaticDeletion:false,honorLegalHolds:true},owner.cookie));
 const preview=await r.call('/api/auth/erasure/preview',post({kind:'person',target:worker.id},owner.cookie));assert.equal(preview.status,200);const proposal=await preview.json();
 const erased=await r.call('/api/auth/erasure/confirm',post({previewId:proposal.id,confirmation:'ERASE',destinations:[]},owner.cookie));assert.equal(erased.status,200,await erased.clone().text());const receipt=await erased.json();
 const invitationPreview=await r.call('/api/auth/erasure/preview',post({kind:'person',target:invitationPerson.id},owner.cookie));assert.equal(invitationPreview.status,200);
 const invitationErased=await r.call('/api/auth/erasure/confirm',post({previewId:(await invitationPreview.json()).id,confirmation:'ERASE',destinations:[]},owner.cookie));assert.equal(invitationErased.status,200,await invitationErased.clone().text());const invitationReceipt=await invitationErased.json();
 await r.restart();
 const replayedCapture=await r.call(capturePath+'&cursor='+encodeURIComponent(capture.nextCursor),{cookie:owner.cookie});
 assert.equal(replayedCapture.status,409,'erasure invalidates the prior capture rather than reviving its personal rows');
 const retainedCapture=(await r.db.prepare('SELECT detail FROM auth_role_operations WHERE id=?').bind(capture.exportOperationId).first()).detail;
 assert.deepEqual(JSON.parse(retainedCapture),{erasure:invitationReceipt.reference},'real erasure replaces retained export detail with an opaque reference');
 assert.ok(!retainedCapture.includes(invitationPerson.id));
 const after=await read(r,'/api/auth/audit?event=person_onboarded',owner.cookie),row=after.events.find(e=>e.eventId===original.eventId);assert.ok(row);assert.equal(row.subject_id,receipt.reference);
 for(const personal of ['Morgan Synthetic','synthetic-auth-6@example.com',worker.id])assert.ok(!JSON.stringify(after).includes(personal));
 assert.equal(row.eventId,original.eventId);assert.equal((await r.db.prepare('SELECT COUNT(*) AS n FROM oa_operators WHERE id=?').bind(worker.id).first()).n,0);
 for(const door of ['/api/auth/audit','/api/auth/roles/audit','/api/auth/activity','/api/auth/audit/export']) {
  const result=await read(r,door,owner.cookie),events=Array.isArray(result)?result:result.events;
  const retained=events.find(e=>e.id===invitation.id);assert.ok(retained,door+' retains the invitation');assert.equal(retained.subject_id,invitationReceipt.reference,door+' anonymizes the historical invitation');
  const related=events.filter(e=>erasedIds.has(e.id));assert.equal(related.length,erasedIds.size);
  for(const personal of ['Taylor Historical','synthetic-auth-7@example.com','synthetic-auth-8@example.com','synthetic-auth-9@example.com',invitationPerson.id])assert.ok(!JSON.stringify(related).includes(personal),door+' removes historical personal data');
 }
 const stored=(await r.db.prepare('SELECT * FROM auth_activity ORDER BY id').all()).results;
 assert.equal(stored.find(e=>e.id===invitation.id).subject_id,invitationReceipt.reference,'native persistent evidence is redacted, not merely the projection');
 assert.equal((await r.db.prepare('SELECT COUNT(*) AS n FROM oa_operators WHERE id=?').bind(invitationPerson.id).first()).n,0);

 const replacementEvent=(await read(r,'/api/auth/audit?person='+replacementPerson.id+'&event=person_onboarded',owner.cookie)).events[0];assert.equal(JSON.parse(replacementEvent.detail).email,'synthetic-auth-7@example.com','independently attributed evidence stays with the new holder');
 const replacementRow=await r.db.prepare('SELECT email,display_name FROM oa_operators WHERE id=?').bind(replacementPerson.id).first();assert.deepEqual(replacementRow,{email:'synthetic-auth-7@example.com',display_name:'Independent New Holder'});
 assert.equal((await r.call('/api/auth/me',{cookie:replacementIdentity.cookie})).status,200,'the new holder keeps the existing passkey session');
 assert.equal((await r.db.prepare('SELECT COUNT(*) AS n FROM auth_passkeys WHERE person_id=?').bind(replacementPerson.id).first()).n,1,'the new holder keeps the enrolled factor');
 assert.ok(await emailSession(r,'synthetic-auth-7@example.com'),'the new holder of a historical address can still sign in');

});
