import assert from 'node:assert/strict';
import {activity, approve, file, mint, ownerInstall, passkeyPerson, post, signInAgain} from './agents-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';
import {scimServer} from './scim-server.mjs';
import {readCsv} from '../../src/auth/move-in/csv.mjs';
import {portableTables} from '../../src/auth/stores.mjs';
const result = async(response, status=200) => { assert.equal(response.status,status,await response.clone().text()); return response.json(); };
const change = async(r, owner, data) => {
 const preview=await result(await r.call('/api/auth/roles/preview',post(data,owner.cookie)));
 return result(await r.call('/api/auth/roles/apply',post({previewId:preview.previewId},owner.cookie)));
};
const allResources={view:{people:['*'],groups:['*'],apps:['*'],cases:['*']},edit:{people:['*'],groups:['*'],apps:['*'],cases:['*']}};

export async function mfaReportFlow(t) {
 const {r,owner}=await ownerInstall(t), group=await result(await r.call('/api/auth/groups/create',post({name:'Reconciled workforce'},owner.cookie)),201);
 const command=async(path,data,status=200)=>result(await r.call('/api/auth/'+path,post(data,owner.cookie)),status);
 const ids=[];
 for(let i=0;i<20;i++) {
  const id='synthetic-auth-'+(110+i),email=id+'@example.com';ids.push(id);
  if(i<15)await passkeyPerson(r,id,email,'member');else await r.person(id,email);
  await command('groups/add',{groupId:group.id,personId:id});
  await command('directory/edit',{personId:id,source:'hr',set:{department:i===19?'Support':'Engineering'}});
 }
 const query='?group='+group.id, read=(suffix='',cookie=owner.cookie)=>r.call('/api/auth/reports/mfa-enrollment'+query+suffix,{cookie});
 const report=await result(await read());
 assert.equal(report.rowCount,20);assert.equal(report.directoryCount,20);
 assert.deepEqual(report.rows.map(row=>row.personId).sort(),ids.sort());
 assert.equal(report.rows.filter(row=>row.factorTypes.includes('passkey')).length,15);
 assert.equal(report.rows.filter(row=>row.mfaCompliant===false).length,5);
 assert.equal(report.rows.filter(row=>row.mfaCompliant==='unknown').length,15,'unknown employer policy never becomes a compliance claim');
 assert.ok(report.rows.every(row=>row.passwordOnly==='unknown'),'unbuilt password state is never inferred');
 const directory=await result(await r.call('/api/auth/directory?group='+group.id,{cookie:owner.cookie}));
 assert.deepEqual(report.rows.map(row=>row.personId).sort(),directory.people.map(row=>row.id).sort());
 const exportReply=await read('&format=csv');assert.equal(exportReply.status,200);assert.equal(exportReply.headers.get('x-auth-report-count'),'20');
 assert.equal((await exportReply.text()).trim().split('\r\n').length,21);
 assert.ok((await result(await read('&department=Support'))).rowCount===1);
 assert.equal((await read('',await emailSession(r,'synthetic-auth-110@example.com'))).status,403,'email session cannot read administrative factor facts');
 const reader=await passkeyPerson(r,'report-reader','synthetic-auth-130@example.com','member');
 const role=await change(r,owner,{kind:'role',role:{name:'Scoped report reader',rank:4,permissions:['audit.view']}});
 await change(r,owner,{kind:'grant',personId:'report-reader',roleId:role.plan.role.id,resources:{view:{people:['synthetic-auth-110'],groups:[]},edit:{}}});
 const scoped=await result(await r.call('/api/auth/reports/mfa-enrollment',{cookie:reader.cookie}));assert.equal(scoped.rowCount,1);assert.equal(scoped.rows[0].personId,'synthetic-auth-110');
 assert.equal((await read('',reader.cookie)).status,403,'a group filter also needs that group in view scope');
 assert.equal((await r.call('/api/auth/reports/mfa-enrollment?format=csv',{cookie:reader.cookie})).status,403,'view permission cannot export');
 const audit=await r.db.prepare("SELECT detail FROM auth_role_operations WHERE permission='reports.export'").all();
 assert.ok(audit.results.some(row=>JSON.parse(row.detail).rowCount===20));
 assert.equal((await r.call('/api/auth/reports/mfa-enrollment?department=Engineering&department=Support',{cookie:owner.cookie})).status,400);
}
export async function administratorsReportFlow(t) {
 const {r,owner}=await ownerInstall(t);await passkeyPerson(r,'custom-admin','synthetic-auth-131@example.com','member');
 const role=await change(r,owner,{kind:'role',role:{name:'Published custom auditor',rank:7,permissions:['audit.view']}});
 const grant=await change(r,owner,{kind:'grant',personId:'custom-admin',roleId:role.plan.role.id,resources:allResources});
 const read=async()=>result(await r.call('/api/auth/reports/administrators',{cookie:owner.cookie}));
 assert.equal((await read()).rows.find(row=>row.personId==='custom-admin').grants[0].role,'Published custom auditor');
 await change(r,owner,{kind:'revoke',grantId:grant.plan.id});
 assert.ok(!(await read()).rows.some(row=>row.personId==='custom-admin'));
}
export async function dormantReportFlow(t) {
 const {r,owner}=await ownerInstall(t),now=r.now;r.now-=91*86400000;
 await passkeyPerson(r,'dormant','synthetic-auth-132@example.com','member');r.now=now;
 await passkeyPerson(r,'recent','synthetic-auth-133@example.com','member');
 const report=await result(await r.call('/api/auth/reports/dormant-accounts',{cookie:owner.cookie}));
 assert.ok(report.rows.some(row=>row.personId==='dormant'&&row.lastSignInAt!=='unknown'));
 assert.ok(!report.rows.some(row=>row.personId==='recent'));
 assert.equal(report.directoryCount,report.rowCount);
 assert.equal((await r.call('/api/auth/reports/dormant-accounts?dormantDays=0',{cookie:owner.cookie})).status,400);
}
export async function terminatedReportFlow(t) {
 const {r,owner}=await ownerInstall(t),token='synthetic-auth-134',edge=await scimServer(t,token);r.scimServer=edge.url;
 const command=async(path,data,status=200)=>result(await r.call('/api/auth/'+path,post(data,owner.cookie)),status);
 for(const [id,email] of [['left','synthetic-auth-135@example.com'],['held','synthetic-auth-136@example.com']])await passkeyPerson(r,id,email,'member');
 const app=await command('company-apps/create',{name:'Unresolved payroll access',entityId:'https://payroll.example.com',acsUrl:'https://payroll.example.com/acs'},201);
 for(const id of ['left','held'])await command('company-apps/assign',{appId:app.id,principalType:'person',principalId:id});
 await command('provisioning/connect',{appId:app.id,baseUrl:'https://scim.example.com/scim/v2',token,pushGroups:false},201);
 await command('provisioning/sync',{appId:app.id});
 await command('directory/edit',{personId:'left',source:'hr',state:'terminated'});
 await command('provisioning/sync',{appId:app.id});
 edge.fail(20,503);
 await command('directory/edit',{personId:'held',source:'hr',state:'terminated'});
 await command('provisioning/sync',{appId:app.id});
 const report=await result(await r.call('/api/auth/reports/terminated-people',{cookie:owner.cookie}));
 assert.equal(report.rowCount,2);assert.equal(report.directoryCount,2);
 const held=report.rows.find(row=>row.personId==='held'),left=report.rows.find(row=>row.personId==='left');
 assert.deepEqual(held.unresolvedApps,['Unresolved payroll access']);assert.equal(held.fullDeprovisionAt,'unknown');
 assert.equal(held.localDenialAt,held.terminationEffectiveAt);
 assert.deepEqual(left.unresolvedApps,[]);assert.notEqual(left.remoteVerifiedAt,'unknown');
 assert.equal(left.fullDeprovisionAt,left.remoteVerifiedAt);
 const health=await result(await r.call('/api/auth/reports/connector-health',{cookie:owner.cookie}));
 assert.equal(health.rows[0].status,'unhealthy');assert.ok(health.rows[0].openFailures>0);
 await command('directory/edit',{personId:'held',source:'hr',set:{name:'Held worker profile revised'}});
 const revised=await result(await r.call('/api/auth/reports/terminated-people',{cookie:owner.cookie}));
 const residual=revised.rows.find(row=>row.personId==='held');assert.deepEqual(residual.unresolvedApps,['Unresolved payroll access']);assert.equal(residual.remoteVerifiedAt,'unknown','superseding an old leaver queue never fabricates remote completion');
 assert.ok(!JSON.stringify([report,health,revised]).includes(token));
}

export async function leaverTimelinessFlow(t) {
 const {r,owner:originalOwner}=await ownerInstall(t);
 let owner=originalOwner;
 const primary=await scimServer(t,'synthetic-timing-primary'), secondary=await scimServer(t,'synthetic-timing-secondary');
 r.edges={'https://scim.example.com':primary.url,'https://directory.example.com':secondary.url};
 const command=async(path,data,status=200)=>result(await r.call('/api/auth/'+path,post(data,owner.cookie)),status);
 const leavers={};
 for(const id of ['fast','later','held','before','after'])leavers[id]=await passkeyPerson(r,id,`${id}@example.com`,'member');
 const makeApp=async(name,host,edge,ids,deprovision='deactivate')=>{
  const app=await command('company-apps/create',{name,entityId:host,acsUrl:host+'/acs'},201);
  for(const id of ids)await command('company-apps/assign',{appId:app.id,principalType:'person',principalId:id});
  await command('provisioning/connect',{appId:app.id,baseUrl:host+'/scim/v2',token:edge.token,pushGroups:false,deprovision},201);
  return app;
 };
 const payroll=await makeApp('Payroll, US','https://scim.example.com',primary,['fast','held']);
 const expenses=await makeApp('Expenses','https://directory.example.com',secondary,['fast','later'],'delete');
 const unmanaged=await command('company-apps/create',{name:'Manual offboarding',entityId:'https://manual.example.com',acsUrl:'https://manual.example.com/acs'},201);
 await command('company-apps/assign',{appId:unmanaged.id,principalType:'person',principalId:'before'});
 const timestamp=at=>new Date(at).toISOString();
 const hour=3600000, day=24*hour, from=Date.parse(timestamp(r.now+day).slice(0,10));
 const terminate=async id=>{
  const session=await signInAgain(r,leavers[id],`${id}@example.com`);
  assert.equal((await r.call('/api/auth/me',{cookie:session.cookie})).status,200);
  await command('directory/edit',{personId:id,source:'hr',state:'terminated'});
  assert.equal((await r.call('/api/auth/me',{cookie:session.cookie})).status,401);
 };
 r.now=from-1;
 owner=await signInAgain(r,owner,'owner@example.com');
 await terminate('before');
 r.now=from;
 secondary.fail(1,503,29*60);
 await terminate('fast');
 r.now=from+60000;
 secondary.fail(1,503);
 await terminate('later');
 r.now=from+120000;
 primary.fail(30,503);
 await terminate('held');

 r.now=from+28*60000;
 secondary.fail(1,503,3600);
 assert.equal((await r.call('/',{action:'maintain'})).status,200);
 r.now=from+29*60000;
 assert.equal((await r.call('/',{action:'maintain'})).status,200);
 r.now=from+2*hour;
 const laterVerifiedAt=r.now+120000;
 await r.db.prepare(`CREATE TRIGGER synthetic_timing_write_failure BEFORE INSERT ON auth_activity_details
  WHEN json_extract(NEW.detail,'$.verifiedAt') IS NOT NULL
   AND EXISTS(SELECT 1 FROM auth_activity WHERE id=NEW.activity_id AND event='offboarding_scim' AND subject_id='later')
  BEGIN SELECT RAISE(ABORT,'synthetic_timing_write_failure'); END;`).run();
 try {
  assert.equal((await r.call('/',{action:'maintain'})).status,500);
  assert.ok(![...secondary.users.values()].some(user=>user.externalId==='later'),'the remote delete succeeded before the storage interruption');
  assert.equal((await r.db.prepare("SELECT state FROM auth_scim_accounts WHERE subject_id='later' AND app_id=?").bind(expenses.id).first()).state,'active');
 } finally {await r.db.exec('DROP TRIGGER synthetic_timing_write_failure');}
 await r.restart();
 r.now=laterVerifiedAt;
 assert.equal((await r.call('/',{action:'maintain'})).status,200);
 assert.equal([...primary.users.values()].find(user=>user.externalId==='fast').active,false);
 assert.equal([...primary.users.values()].find(user=>user.externalId==='held').active,true);
 assert.ok(![...secondary.users.values()].some(user=>user.externalId==='later'));

 owner=await signInAgain(r,owner,'owner@example.com');
 const preparer=await mint(r,owner.cookie);
 const restore=await file(r,preparer,{kind:'restore_person',target:'fast',reason:'Worker rehired'});
 assert.equal((await result(await approve(r,owner,restore))).status,'done');
 const rehired=await result(await r.call('/api/auth/reports/joiner-leaver-timeliness',{cookie:owner.cookie}));
 assert.equal(rehired.rows.find(row=>row.personId==='fast').status,'active','a rehire stays in the prior termination cohort');
 r.now=from+day;
 owner=await signInAgain(r,owner,'owner@example.com');
 await terminate('after');
 await terminate('fast');
 await r.restart();

 const date=timestamp(from).slice(0,10), query=`from=${date}&to=${date}`;
 const path='/api/auth/reports/joiner-leaver-timeliness';
 const read=(suffix='',cookie=owner.cookie)=>r.call(path+'?'+query+suffix,{cookie});
 const exportReply=await read('&format=csv');
 assert.equal(exportReply.status,200,await exportReply.clone().text());
 assert.equal(exportReply.headers.get('x-auth-report-count'),'3');
 assert.match(exportReply.headers.get('content-disposition'),/attachment/);
 const csvText=await exportReply.text();
 assert.ok(!csvText.includes(primary.token)&&!csvText.includes(secondary.token));
 const [columns,...records]=readCsv(csvText,5);
 const csvRows=records.map(row=>Object.fromEntries(columns.map((key,i)=>[key,row[i]])));
 const people=Object.fromEntries(csvRows.filter(row=>row.rowType==='leaver').map(row=>[row.personId,row]));
 assert.deepEqual(Object.keys(people).sort(),['fast','held','later']);
 const summary=csvRows.find(row=>row.rowType==='summary');
 assert.deepEqual([summary.periodFrom,summary.periodTo,summary.totalLeavers,summary.within1Hour,summary.within24Hours],[date,date,'3','1','2']);
 assert.equal(Number(summary.within1HourPercent),100*(1/3));
 assert.equal(Number(summary.within24HoursPercent),100*(2/3));

 const audit=await activity(r,'person_terminated');
 const timings=await activity(r,'offboarding_scim');
 const deliveries=(await r.db.prepare("SELECT * FROM auth_provisioning WHERE reason='person_terminated'").all()).results;
 const events=(await r.db.prepare("SELECT subject,occurred_at FROM auth_events WHERE type='person.terminated'").all()).results;
 for(const [id,row] of Object.entries(people)){
  const recorded=audit.find(item=>item.subject_id===id);
  assert.equal(row.localDenialAt,timestamp(recorded.created_at));
  assert.equal(row.leaverEventAt,timestamp(events.find(event=>JSON.parse(event.subject).id===id).occurred_at));
  const apps=JSON.parse(row.apps);
  assert.deepEqual(apps.map(app=>app.appId).sort(),recorded.detail.offboardingApps.map(app=>app.appId).sort());
  for(const app of apps){
   const work=deliveries.find(item=>item.app_id===app.appId&&item.subject_id===id&&item.event_at<from+day);
   const attempts=timings.filter(({detail})=>detail.terminationId===recorded.id&&detail.appId===app.appId).map(({detail})=>detail);
   const verification=attempts.find(attempt=>attempt.verifiedAt!==null);
   assert.equal(app.eventAt,timestamp(work.event_at));
   assert.equal(app.dispatchedAt,timestamp(work.dispatched_at));
   assert.equal(app.verifiedAt,work.verified_at===null?'unknown':timestamp(work.verified_at));
   assert.equal(app.dispatchedAt,timestamp(attempts[0].dispatchedAt));
   assert.equal(app.verifiedAt,verification ? timestamp(verification.verifiedAt) : 'unknown');
  }
 }
 assert.equal(people.fast.fullDeprovisionAt,timestamp(from+29*60000));
 assert.equal(people.later.fullDeprovisionAt,timestamp(laterVerifiedAt));
 assert.equal(people.held.fullDeprovisionAt,'unknown');
 assert.deepEqual(JSON.parse(people.held.unresolvedApps),['Payroll, US']);
 assert.deepEqual([people.fast.completedWithin1Hour,people.later.completedWithin1Hour,people.later.completedWithin24Hours,people.held.completedWithin24Hours],
  ['true','false','true','false']);
 const json=await result(await read());
 assert.equal(json.rowCount,3);
 assert.equal(json.summary.within24Hours,2);
 const nextDate=timestamp(from+day).slice(0,10);
 const next=await result(await r.call(path+`?from=${nextDate}`,{cookie:owner.cookie}));
 assert.deepEqual(next.rows.map(row=>row.personId).sort(),['after','fast']);
 assert.equal(next.rows.find(row=>row.personId==='fast').localDenialAt,timestamp(from+day));
 assert.equal((await activity(r,'person_rehired')).find(row=>row.subject_id==='fast').created_at,laterVerifiedAt);

 // These are the report inputs that the Auth archive excludes and retains.
 const portable=portableTables();
 for(const name of ['auth_activity','auth_activity_details'])assert.ok(portable.includes(name));
 for(const name of ['auth_provisioning','auth_agent_proposals'])assert.ok(!portable.includes(name));
 await r.db.batch(['auth_provisioning','auth_agent_proposals'].map(name=>r.db.prepare(`DELETE FROM ${name}`)));
 const withoutQueue=await result(await read());
 assert.deepEqual(withoutQueue.rows,json.rows);
 assert.deepEqual(withoutQueue.summary,json.summary);
 const exports=await activity(r,'reports.export');
 assert.deepEqual(exports.at(-1).detail.filters,{group:null,workerType:null,department:null,from:date,to:date});
 assert.equal(exports.at(-1).detail.rowCount,3);

 const reader=await passkeyPerson(r,'timing-reader','timing-reader@example.com','member');
 const role=await change(r,owner,{kind:'role',role:{name:'Timing exporter',rank:4,permissions:['audit.export']}});
 await change(r,owner,{kind:'grant',personId:'timing-reader',roleId:role.plan.role.id,
  resources:{view:{people:['fast','held'],apps:[expenses.id]},edit:{}}});
 const scoped=await read('&format=csv',reader.cookie);
 assert.equal(scoped.status,200);
 const scopedText=await scoped.text();
 assert.ok(!scopedText.includes(payroll.id)&&!scopedText.includes('Payroll, US')&&!scopedText.includes('later@example.com'));
 assert.equal(scoped.headers.get('x-auth-report-count'),'2');
 const scopedRows=readCsv(scopedText,4);
 assert.equal(scopedRows.find(row=>row[0]==='summary')[columns.indexOf('within24Hours')],'0','hidden app evidence is excluded from completion');
 const empty=await result(await r.call(path+'?from=2028-01-01&to=2028-01-01',{cookie:owner.cookie}));
 assert.equal(empty.summary.totalLeavers,0);
 assert.equal(empty.summary.within1HourPercent,null);
 const emptyCsv=await r.call(path+'?from=2028-01-01&format=csv',{cookie:owner.cookie});
 assert.equal(emptyCsv.status,200);
 const [,emptySummary]=readCsv(await emptyCsv.text(),2);
 assert.equal(emptySummary[columns.indexOf('within1HourPercent')],'');
 assert.equal(emptySummary[columns.indexOf('periodTo')],'');
 const priorDate=timestamp(from-1).slice(0,10), priorPath=path+`?from=${priorDate}&to=${priorDate}`;
 const prior=await result(await r.call(priorPath,{cookie:owner.cookie}));
 assert.equal(prior.rows[0].personId,'before');
 assert.deepEqual(prior.rows[0].unresolvedApps,['Manual offboarding']);
 assert.equal(prior.rows[0].apps[0].dispatchedAt,'unknown');
 assert.equal(prior.summary.within24Hours,0,'an app without a connector still needs verification');
 const beforeAudit=audit.find(item=>item.subject_id==='before');
 await r.db.prepare("UPDATE auth_activity_details SET detail=json_remove(detail,'$.offboardingApps') WHERE activity_id=?").bind(beforeAudit.id).run();
 const legacy=await result(await r.call(priorPath,{cookie:owner.cookie}));
 assert.deepEqual(legacy.rows[0].unresolvedApps,['Manual offboarding']);
 assert.equal(legacy.rows[0].localDenialAt,'unknown');
 assert.equal(legacy.rows[0].completedWithin24Hours,'unknown');

 const other=await command('organizations/create',{name:'Other employer'},201);
 const employer={origin:r.origin,get now(){return r.now;},mails:()=>r.mails(),call:(route,options)=>r.call('/org/'+other.id+route,options)};
 const employerOwner=await register(employer,await emailSession(employer,'owner@example.com'));
 const employerReport=await result(await employer.call(path+'?'+query,{cookie:employerOwner.cookie}));
 assert.equal(employerReport.employer,other.id);
 assert.equal(employerReport.summary.totalLeavers,0,'the other employer starts with its own empty history');
 assert.equal((await employer.call(path,{cookie:owner.cookie})).status,401);
 for(const invalid of ['from=2027-02-29','from=2027-03-01&to=2027-02-28','from=2027-03-01&from=2027-03-01']){
  assert.equal((await r.call(path+'?'+invalid,{cookie:owner.cookie})).status,400);
 }
}
