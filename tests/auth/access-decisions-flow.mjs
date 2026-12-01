import assert from 'node:assert/strict';
import {samlInstall,addApp} from './saml-helpers.mjs';
import {passkeyPerson,post,signInAgain} from './agents-helpers.mjs';
import {authenticate,register} from './webauthn.mjs';
import {cookieOf,emailSession} from './runtime.mjs';
import {scimServer} from './scim-server.mjs';

const result=async(response,status=200)=>{assert.equal(response.status,status,await response.clone().text());return response.json();};
export async function decisionProof(r,actor,data) {
 const offered=await r.call('/api/auth/decisions/options',post(data,actor.cookie));
 if(offered.status!==200)return {refused:offered};
 const tx=await offered.json();return {transaction:tx.transaction,cookie:actor.cookie+'; '+cookieOf(offered),response:actor.key.authenticate(tx.options)};
}
export async function decide(r,actor,data) {
 const proof=await decisionProof(r,actor,data);
 return proof.refused??r.call('/api/auth/decisions/commit',post({transaction:proof.transaction,response:proof.response},proof.cookie));
}
export const submitRequest=(r,actor,data)=>decide(r,actor,{kind:'request_submit',targetId:data.appId,operation:'request',reason:data.purpose,role:data.role,durationMs:data.durationMs});
export async function accessDecisionsFlow(t) {
 const r=await samlInstall(t),manager=await passkeyPerson(r,'manager','manager@example.com','member');
 // Sign in again with a passkey, without transferring the enrollment email proof.
 manager.cookie=cookieOf((await authenticate(r,manager.key)).response);
 const session=await r.db.prepare("SELECT local_email_verified_at FROM auth_sessions WHERE person_id='manager' ORDER BY created_at DESC,rowid DESC LIMIT 1").first();assert.equal(session.local_email_verified_at,null);
 const group=await result(await r.admin('groups/create',{name:'Product operations'},),201);
 await result(await r.admin('groups/owners/add',{groupId:group.id,personId:'manager'}));
 const {emailSession}=await import('./runtime.mjs'),emailOwner=await emailSession(r,'owner@example.com');
 const limited=await result(await r.call('/api/auth/decisions',{cookie:emailOwner}));assert.equal(limited.canManage,false);assert.deepEqual(limited.groups,[]);assert.deepEqual(limited.people,[]);
 const params={kind:'group',targetId:group.id,personId:'ada@example.com',operation:'add',reason:'Project delivery access'};
 assert.equal((await r.call('/api/auth/decisions/options',post(params,r.bob))).status,403,'email alone is not a decision proof');
 await result(await decide(r,manager,params));
 assert.ok(await r.db.prepare("SELECT 1 FROM auth_group_members WHERE group_id=? AND person_id='ada'").bind(group.id).first());
 const expired=await decisionProof(r,manager,{...params,personId:'bob'});r.now+=15*60000+1;assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:expired.transaction,response:expired.response},expired.cookie))).status,400,'a decision assertion expires after fifteen minutes');r.tick();
 const replay=await decisionProof(r,manager,{...params,personId:'bob'});await result(await r.call('/api/auth/decisions/commit',post({transaction:replay.transaction,response:replay.response},replay.cookie)));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:replay.transaction,response:replay.response},replay.cookie))).status,400);
 assert.equal((await decide(r,manager,{...params,personId:'manager'})).status,403);
 const stale=await decisionProof(r,manager,{...params,operation:'remove'});
 await result(await r.admin('groups/add',{groupId:group.id,personId:'owner'}));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:stale.transaction,response:stale.response},stale.cookie))).status,409);
 const removed=await decisionProof(r,manager,{...params,operation:'remove'});
 await result(await r.admin('groups/owners/remove',{groupId:group.id,personId:'manager'}));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:removed.transaction,response:removed.response},removed.cookie))).status,403);
 await result(await r.admin('groups/owners/add',{groupId:group.id,personId:'manager'}));
 await result(await r.admin('decisions/privilege',{kind:'group',targetId:group.id,privileged:true}));
 assert.equal((await decide(r,manager,{...params,operation:'remove'})).status,403);
 await result(await decide(r,r.owner,{...params,operation:'remove'}));
 assert.equal((await r.call('/api/auth/recovery/approve',post({id:'not-a-recovery'},manager.cookie))).status,403);
 assert.equal((await r.call('/api/auth/decisions/privilege',post({kind:'group',targetId:group.id,privileged:false},manager.cookie))).status,403);
 // App classification protects every group that grants that app.
 const app=await addApp(r,{name:'Salesforce project workspace',entityId:'https://salesforce.example.com',acsUrl:'https://salesforce.example.com/acs',assign:[]});
 await result(await r.admin('company-apps/assign',{appId:app.id,principalType:'group',principalId:group.id,role:'reader'}));
 await result(await r.admin('decisions/privilege',{kind:'group',targetId:group.id,privileged:false}));
 await result(await r.admin('decisions/privilege',{kind:'app',targetId:app.id,privileged:true}));
 assert.equal((await decide(r,manager,params)).status,403);
 await result(await r.admin('decisions/privilege',{kind:'app_role',targetId:app.id,role:'reader',privileged:false}));
 await result(await decide(r,manager,params));
 const classified=await decisionProof(r,manager,{...params,operation:'remove'});assert.ok(classified.transaction);
 assert.equal((await r.call('/api/auth/decisions/privilege',post({kind:'app_role',targetId:app.id,role:'reader',privileged:false},manager.cookie))).status,403);
 await result(await r.admin('decisions/privilege',{kind:'app_role',targetId:app.id,role:'reader',privileged:true}));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:classified.transaction,response:classified.response},classified.cookie))).status,403,'a changed app-role classification protects an already offered group decision');
 const history=(await r.db.prepare("SELECT * FROM auth_decision_operations WHERE actor_id='manager'").all()).results;assert.equal(history.length,3);assert.ok(history.every(h=>h.reason));
}
export async function requestDecisionsFlow(t) {
 const r=await samlInstall(t),manager=await passkeyPerson(r,'manager','manager@example.com','member'),employee=await passkeyPerson(r,'worker','worker@example.com','member');
 manager.cookie=cookieOf((await authenticate(r,manager.key)).response);
 const app=await addApp(r,{name:'Salesforce',entityId:'https://salesforce.example.com',acsUrl:'https://salesforce.example.com/acs',assign:[]});
 await result(await r.admin('decisions/privilege',{kind:'app',targetId:app.id,privileged:false}));
 await result(await r.admin('requests/policy',{appId:app.id,deciderId:'manager',maxDurationMs:3600000}));
 assert.equal((await r.call('/api/auth/requests/create',post({appId:app.id,purpose:'Unconfirmed submission',durationMs:60000},employee.cookie))).status,403,'the old implicit-proof creation door cannot submit access');
 const offeredSubmission=await decisionProof(r,employee,{kind:'request_submit',targetId:app.id,operation:'request',reason:'Exact purpose and role',role:'reader',durationMs:60000});assert.ok(offeredSubmission.transaction);
 await result(await r.admin('requests/policy',{appId:app.id,deciderId:'manager',maxDurationMs:3600000}));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:offeredSubmission.transaction,response:offeredSubmission.response},offeredSubmission.cookie))).status,409,'an offered submission is bound to its exact policy revision');
 const request=await result(await submitRequest(r,employee,{appId:app.id,purpose:'Quarterly customer account handover',role:'reader',durationMs:60000}),201);
 assert.equal((await decide(r,employee,{kind:'request',targetId:request.id,operation:'approve',reason:'Self approval'})).status,403);
 const stale=await decisionProof(r,manager,{kind:'request',targetId:request.id,operation:'approve',reason:'Need access for handover'});
 await result(await r.admin('requests/policy',{appId:app.id,deciderId:'owner',maxDurationMs:3600000}));
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:stale.transaction,response:stale.response},stale.cookie))).status,409);
 await result(await r.call('/api/auth/requests/cancel',post({id:request.id},employee.cookie)));
 await result(await r.admin('requests/policy',{appId:app.id,deciderId:'manager',maxDurationMs:3600000}));
 const next=await result(await submitRequest(r,employee,{appId:app.id,purpose:'Read project records',role:'reader',durationMs:60000}),201);
 const decision={kind:'request',targetId:next.id,operation:'approve',reason:'Approved read-only handover'},proof=await decisionProof(r,manager,decision),competing=await decisionProof(r,manager,decision);
 const races=await Promise.all([r.call('/api/auth/decisions/commit',{...post({transaction:proof.transaction,response:proof.response},proof.cookie),barrier:{name:'request-approval',size:2}}),r.call('/api/auth/decisions/commit',{...post({transaction:competing.transaction,response:competing.response},competing.cookie),barrier:{name:'request-approval',size:2}})]);
 assert.deepEqual(races.map(response=>response.status).sort(),[200,409]);
 assert.equal((await r.db.prepare('SELECT COUNT(*) AS n FROM auth_decision_operations WHERE target_id=?').bind(next.id).first()).n,1);
 assert.equal((await r.call('/api/auth/decisions/commit',post({transaction:proof.transaction,response:proof.response},proof.cookie))).status,400);
 assert.deepEqual((await result(await r.call('/api/auth/launcher',{cookie:employee.cookie}))).apps.map(a=>a.id),[app.id]);
 r.now+=61000;await r.call('/',{action:'maintain'});
 const expiredTiles=(await result(await r.call('/api/auth/launcher',{cookie:employee.cookie}))).apps;
 assert.deepEqual(expiredTiles.map(a=>[a.id,a.state,a.launch]),[[app.id,'expired',null]]);
 const expired=await r.db.prepare('SELECT * FROM auth_access_requests WHERE id=?').bind(next.id).first();assert.equal(expired.state,'revocation_pending','no connector acknowledgment can close remote removal');
 await r.restart();assert.equal((await r.db.prepare('SELECT state FROM auth_access_requests WHERE id=?').bind(next.id).first()).state,'revocation_pending');
 // The same decider cannot grant privileged access with ordinary proof. After
 // an owner grants administration, the fresh administrator gate succeeds.
 await result(await r.admin('decisions/privilege',{kind:'app_role',targetId:app.id,role:'administrator',privileged:true}));
 const privileged=await result(await submitRequest(r,employee,{appId:app.id,purpose:'Privileged operations shift',role:'administrator',durationMs:60000}),201);
 assert.equal((await decide(r,manager,{kind:'request',targetId:privileged.id,operation:'approve',reason:'Operations duty'})).status,403);
 await result(await r.admin('people/role',{personId:'manager',role:'admin'}));
 const {signInAgain}=await import('./agents-helpers.mjs');manager.cookie=(await signInAgain(r,manager,'manager@example.com')).cookie;
 await result(await decide(r,manager,{kind:'request',targetId:privileged.id,operation:'approve',reason:'Administrator-approved operations duty'}));

}
export async function twoStepRequestFlow(t) {
 const r=await samlInstall(t);
 const manager=await passkeyPerson(r,'manager','manager@example.com','member');
 const approver=await passkeyPerson(r,'app-approver','app-approver@example.com','member');
 const employee=await passkeyPerson(r,'worker','worker@example.com','member');
 manager.cookie=cookieOf((await authenticate(r,manager.key)).response);
 const app=await addApp(r,{name:'Reporting workspace',entityId:'https://reports.example.com',acsUrl:'https://reports.example.com/acs',assign:[]});
 const policy={appId:app.id,deciderId:'app-approver',maxDurationMs:3600000,requireManager:true};
 const file=()=>submitRequest(r,employee,{appId:app.id,purpose:'Review quarterly reports',role:'reader',durationMs:60000});
 const commit=proof=>r.call('/api/auth/decisions/commit',post({transaction:proof.transaction,response:proof.response},proof.cookie));
 const read=async(actor,id)=>(await result(await r.call('/api/auth/requests',{cookie:actor.cookie}))).requests.find(row=>row.id===id);
 const launcher=async()=>(await result(await r.call('/api/auth/launcher',{cookie:employee.cookie}))).apps.find(tile=>tile.id===app.id);
 const editManager=id=>r.admin('directory/edit',{personId:'worker',set:{manager:id}});
 const cancel=id=>r.call('/api/auth/requests/cancel',post({id},employee.cookie));
 const decision=id=>({kind:'request',targetId:id,operation:'approve',reason:'Approved read access for quarterly reporting'});
 const grants=async()=>(await r.db.prepare("SELECT role FROM auth_app_assignments WHERE app_id=? AND principal_type='person' AND principal_id='worker'").bind(app.id).all()).results;

 await result(await r.admin('requests/policy',policy));
 assert.equal((await result(await file(),409)).error,'request_manager_required');
 await result(await editManager('app-approver'));
 assert.equal((await result(await file(),409)).error,'independent_app_approver_required');
 await result(await editManager('manager'));
 await result(await r.admin('requests/policy',{...policy,deciderId:'worker'}));
 assert.equal((await result(await file(),403)).error,'self_approval_refused');
 await result(await r.admin('requests/policy',policy));
 const {id:staleId}=await result(await file(),201);
 const first=await decisionProof(r,manager,decision(staleId));
 await result(await editManager('owner'));
 assert.equal((await result(await commit(first),409)).error,'request_state_changed');
 assert.equal((await read(employee,staleId)).next_decider_id,null);
 assert.equal(await read(manager,staleId),undefined,'a replaced manager loses access to the pending request');
 await result(await cancel(staleId));

 await result(await editManager('manager'));
 const {id:staleFinalId}=await result(await file(),201);
 // The manager can attest to business need even while this role is privileged.
 await result(await decide(r,manager,decision(staleFinalId)));
 assert.equal((await result(await decide(r,approver,decision(staleFinalId)),403)).error,'role_permission_required');
 await result(await r.admin('decisions/privilege',{kind:'app',targetId:app.id,privileged:false}));
 const staleFinal=await decisionProof(r,approver,decision(staleFinalId));
 await result(await editManager('owner'));
 assert.equal((await result(await commit(staleFinal),409)).error,'request_state_changed');
 assert.equal(await read(manager,staleFinalId),undefined,'a past approval does not expose a stale pending request');
 await result(await editManager('manager'));
 assert.equal((await result(await decide(r,approver,decision(staleFinalId)),409)).error,'request_state_changed','restoring the manager does not restore stale approval');
 assert.deepEqual(await grants(),[]);
 await result(await cancel(staleFinalId));

 await result(await editManager('manager'));
 const {id}=await result(await file(),201),approve=decision(id);
 const pending=await read(employee,id);
 assert.deepEqual([pending.next_decider_id,pending.next_decider_name,pending.approval_stage],['manager','manager','manager']);
 assert.equal(await read({cookie:r.bob},id),undefined,'an unrelated employee cannot read the request');
 assert.equal((await result(await decide(r,approver,approve),403)).error,'request_decider_required');
 assert.equal((await result(await decide(r,employee,approve),403)).error,'self_approval_refused');
 const managerProof=await decisionProof(r,manager,approve);
 const managerApproval=await result(await commit(managerProof));
 assert.equal((await commit(managerProof)).status,400);
 assert.deepEqual(await grants(),[]);
 assert.equal((await launcher()).state,'unassigned');
 await r.restart();
 const waiting=await read(employee,id);
 assert.deepEqual([waiting.state,waiting.next_decider_id,waiting.next_decider_name,waiting.approval_stage],['pending','app-approver','app-approver','app']);
 assert.equal(waiting.expires_at,null);
 assert.equal(waiting.manager_approval_id,managerApproval.operationId);
 assert.equal((await result(await decide(r,manager,approve),403)).error,'request_decider_required');
 assert.equal((await result(await decide(r,employee,approve),403)).error,'self_approval_refused');

 r.now+=15000;
 const proofs=await Promise.all([decisionProof(r,approver,approve),decisionProof(r,approver,approve)]);
 const races=await Promise.all(proofs.map(proof=>r.call('/api/auth/decisions/commit',{
  ...post({transaction:proof.transaction,response:proof.response},proof.cookie),barrier:{name:'final-request-approval',size:2},
 })));
 assert.deepEqual(races.map(response=>response.status).sort(),[200,409]);
 assert.deepEqual(await grants(),[{role:'reader'}]);
 assert.equal((await launcher()).state,'ready');
 const approved=await read(employee,id);
 assert.deepEqual([approved.state,approved.decided_by,approved.next_decider_id,approved.expires_at],['approved','app-approver',null,r.now+60000]);
 r.now=approved.expires_at;
 assert.equal((await launcher()).state,'expired');
 await result(await r.call('/',{action:'maintain'}));
 assert.deepEqual(await grants(),[]);

 const deny=id=>({...decision(id),operation:'deny',reason:'Access is unnecessary'});
 const {id:managerDenied}=await result(await file(),201);
 await result(await decide(r,manager,deny(managerDenied)));
 assert.equal((await read(employee,managerDenied)).state,'denied');
 assert.equal((await result(await decide(r,approver,decision(managerDenied)),409)).error,'request_state_changed');
 const {id:appDenied}=await result(await file(),201);
 await result(await decide(r,manager,decision(appDenied)));
 await result(await decide(r,approver,deny(appDenied)));
 assert.deepEqual([(await read(employee,appDenied)).state,await grants()],['denied',[]]);
}
export async function employerRequestFlow(t) {
 const r=await samlInstall(t);
 const org=await result(await r.admin('organizations/create',{name:'Independent reporting employer'}),201);
 const prefix='/org/'+org.id;
 const scoped={origin:r.origin,get now(){return r.now;},mails:()=>r.mails(),call:(path,options)=>r.call(prefix+path,options)};
 // Simulate the schema of an employer provisioned before this migration.
 for(const table of ['auth_request_manager_steps','auth_request_manager_policies']) {
  await r.db.prepare(`DROP TABLE org_${org.id}_${table}`).run();
 }
 let owner=await register(scoped,await emailSession(scoped,'owner@example.com'));
 scoped.admin=(path,data)=>scoped.call('/api/auth/'+path,post(data,owner.cookie));
 const activeMember=async email=>{
  const {id}=await result(await scoped.admin('organizations/invite',{email}),201);
  return {id,...await register(scoped,await emailSession(scoped,email))};
 };
 const manager=await activeMember('manager@example.com'),employee=await activeMember('employee@example.com');
 const app=await addApp(scoped,{name:'Employer reports',entityId:'https://employer-reports.example.com',acsUrl:'https://employer-reports.example.com/acs',assign:[]});
 const ownerId=(await result(await scoped.call('/api/auth/me',{cookie:owner.cookie}))).user.id;
 await result(await scoped.admin('directory/edit',{personId:employee.id,set:{manager:manager.id}}));
 const policy={appId:app.id,deciderId:'owner',maxDurationMs:60000,requireManager:true};
 await result(await scoped.admin('requests/policy',policy),400);
 await result(await scoped.admin('requests/policy',{...policy,deciderId:ownerId}));
 await result(await scoped.admin('followup/settings',{confirm:true,enabled:true,calendar:{timezone:'UTC',weekdays:[1,2,3,4,5],at:'09:00'},
  reminderBusinessDays:1,deadlineBusinessDays:2,recipients:['decider'],escalationRecipients:[ownerId],escalation:'stop_at_deadline'}));
 const {id}=await result(await submitRequest(scoped,employee,{appId:app.id,purpose:'Prepare the report',durationMs:60000}),201);
 const approval={kind:'request',targetId:id,operation:'approve',reason:'Approve reporting access'};
 assert.equal((await decide(r,r.owner,approval)).status,404);
 assert.equal((await scoped.call('/api/auth/requests',{cookie:r.owner.cookie})).status,401);
 const followup=async actor=>(await result(await scoped.call('/api/auth/followup',{cookie:actor.cookie}))).obligations.filter(row=>row.source_id==='access-request:'+id||row.source_id==='access-request:'+id+':app');
 const maintain=async()=>result(await r.call('/',{action:'maintain'}));
 const reminders=async obligation=>(await r.mails()).filter(mail=>mail.text.includes(obligation.id));
 const [managerObligation]=await followup(manager);
 assert.equal(managerObligation.owner_id,manager.id);
 r.now=managerObligation.next_due_at;
 await maintain();
 assert.deepEqual((await reminders(managerObligation)).map(mail=>mail.to),['manager@example.com']);
 r.now=managerObligation.deadline_at;
 await maintain();
 owner=await signInAgain(scoped,owner,'owner@example.com');
 assert.equal((await followup(owner))[0].reminders_stopped_at,r.now);
 manager.cookie=cookieOf((await authenticate(scoped,manager.key)).response);
 await result(await decide(scoped,manager,approval));
 assert.deepEqual(await followup(manager),[]);
 const handedOff=await followup(owner),appObligation=handedOff.find(row=>row.source_id.endsWith(':app'));
 assert.equal(handedOff.find(row=>row.id===managerObligation.id).state,'completed');
 assert.equal(appObligation.owner_id,ownerId);
 assert.equal(appObligation.reminders_stopped_at,null);
 assert.ok(appObligation.next_due_at>r.now);
 r.now=appObligation.next_due_at;
 await r.restart();
 await maintain();
 assert.deepEqual((await reminders(appObligation)).map(mail=>mail.to),['owner@example.com']);
 assert.deepEqual((await reminders(managerObligation)).map(mail=>mail.to).sort(),['manager@example.com','owner@example.com']);
 owner=await signInAgain(scoped,owner,'owner@example.com');
 await result(await decide(scoped,owner,approval));
 assert.ok((await followup(owner)).every(row=>row.state==='completed'));
 r.now=appObligation.deadline_at;
 await maintain();
 assert.equal((await reminders(appObligation)).length,1);
}
export async function accessReviewsFlow(t) {
 const r=await samlInstall(t),manager=await passkeyPerson(r,'manager','manager@example.com','member'),alternate=await passkeyPerson(r,'alternate','alternate@example.com','member'),edge=await scimServer(t,'synthetic-auth-9');r.scimServer=edge.url;
 manager.cookie=cookieOf((await authenticate(r,manager.key)).response);alternate.cookie=cookieOf((await authenticate(r,alternate.key)).response);
 await result(await r.admin('directory/edit',{personId:'bob',set:{kind:'contractor'}}));
 await r.person('build-service','build-service@example.com');await result(await r.admin('directory/edit',{personId:'build-service',set:{kind:'service'}}));
 const app=await addApp(r,{name:'Project CRM',entityId:'https://crm.example.com',acsUrl:'https://crm.example.com/acs',assign:['ada','bob','build-service']});
 await result(await r.admin('provisioning/connect',{appId:app.id,baseUrl:'https://scim.example.com/scim/v2',token:'synthetic-auth-9'}),201);
 const periodEnd=r.now,periodStart=r.now-86400000;
 const review=await result(await r.admin('reviews/create',{name:'Quarterly access certification',reviewerId:'manager',periodStart,periodEnd,dueAt:r.now+3600000,intervalMonths:3}),201);
 const read=async cookie=>result(await r.call('/api/auth/reviews',{cookie:cookie??r.owner.cookie}));
 const initial=(await read()).reviews[0];assert.deepEqual(initial.items.map(i=>i.snapshot.identity.kind).sort(),['contractor','employee','service']);
 const ada=initial.items.find(i=>i.subject_id==='ada'),bob=initial.items.find(i=>i.subject_id==='bob'),service=initial.items.find(i=>i.subject_id==='build-service');
 await result(await r.admin('reviews/delegate',{itemId:service.id,reviewerId:'alternate',reason:'Service access reviewed by platform owner'}));
 assert.equal((await decide(r,manager,{kind:'review',targetId:service.id,operation:'certify',reason:'No longer assigned'})).status,403);
 await result(await decide(r,alternate,{kind:'review',targetId:service.id,operation:'certify',reason:'Build integration is still used'}));
 await result(await decide(r,manager,{kind:'review',targetId:ada.id,operation:'certify',reason:'Employee still needs read access'}));
 edge.fail(10,503);
 await result(await decide(r,manager,{kind:'review',targetId:bob.id,operation:'revoke',reason:'Contract concluded'}));
 const exported=await result(await r.call('/api/auth/reviews/export?id='+review.id,{cookie:r.owner.cookie}));
 assert.equal(exported.review.completion.complete,false);assert.ok(exported.review.completion.unfinished>0);
 assert.equal((await r.admin('reviews/close',{id:review.id})).status,409);
 await result(await r.admin('company-apps/assign',{appId:app.id,principalType:'person',principalId:'manager',role:'reader'}));
 const changed=(await read()).reviews[0];assert.ok(changed.newAccess.some(i=>i.identity.id==='manager'));assert.deepEqual(changed.items.find(i=>i.id===bob.id).snapshot,bob.snapshot);
 r.now=periodEnd+3600001;await r.call('/',{action:'maintain'});await r.restart();
 assert.equal((await read()).reviews[0].overdue,true);assert.equal((await r.db.prepare("SELECT COUNT(*) AS n FROM auth_review_events WHERE review_id=? AND event='overdue_escalated'").bind(review.id).first()).n,1);
 edge.faults.length=0;await r.admin('provisioning/retry',{appId:app.id});
 const final=(await read()).reviews[0];assert.equal(final.completion.complete,true,JSON.stringify(final.completion));
 await result(await r.admin('reviews/close',{id:review.id}));
 assert.equal((await read()).reviews[0].status,'closed');
 // The next quarter is a new immutable snapshot; restart does not create a
 // second campaign for that scheduled period. Explicit disable stops it.
 const {emailSession}=await import('./runtime.mjs'),{signInAgain}=await import('./agents-helpers.mjs');
 const nextAt=(await r.db.prepare('SELECT next_at FROM auth_review_schedules WHERE id=?').bind(initial.schedule_id).first()).next_at;
 r.now=nextAt;await r.call('/',{action:'maintain'});await r.restart();await r.call('/',{action:'maintain'});
 await emailSession(r,'owner@example.com');r.owner=await signInAgain(r,r.owner,'owner@example.com');
 const quarters=await read();assert.equal(quarters.reviews.filter(q=>q.schedule_id===initial.schedule_id).length,2);
 await result(await r.call('/api/auth/reviews/disable-schedule',post({id:initial.schedule_id},r.owner.cookie)));
 r.now+=120*86400000;await r.call('/',{action:'maintain'});await emailSession(r,'owner@example.com');r.owner=await signInAgain(r,r.owner,'owner@example.com');
 assert.equal((await read()).reviews.filter(q=>q.schedule_id===initial.schedule_id).length,2);
}
