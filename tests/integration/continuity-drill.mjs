import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {cp,writeFile,readFile,stat,lstat} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {openApp,cookieOf} from './runtime.mjs';
import {register,authenticate} from '../auth/webauthn.mjs';
import {scimServer} from '../auth/scim-server.mjs';

const execute=promisify(execFile),root=fileURLToPath(new URL('../../',import.meta.url));
// A copied checkout owns its operation lease, independently of rer verify.
const commandEnv={...process.env,CI:'true',WRANGLER_SEND_METRICS:'false',RER_SERVER_JOURNEY:'1'};
delete commandEnv.RER_LOCAL_OPERATION;
const ownerEmail='synthetic-auth-10@emergency.example.com',workerEmail='synthetic-auth-11@company.example.com';
const varsText=vars=>Object.entries(vars).map(([key,value])=>`${key}=${value}`).join('\n')+'\n';
const checkoutFiles=['package.json','edition.json','rer-project.json','rer-setup.json','wrangler.jsonc','scripts','src','public','migrations','deploy.json','composition.lock.json','.node-version','OPERATIONS.json','OPERATIONS.md','ACCEPTANCE.md','RUN-LOCALLY.md','SEED-COMMAND-CONTRACT.md','AUTH-COMMANDS.md','pnpm-lock.yaml'];

async function awaitScim(read,ready) {
 const deadline=Date.now()+10000;
 let value=await read();
 while(!ready(value)&&Date.now()<deadline){await delay(100);value=await read();}
 assert.ok(ready(value),'SCIM operation settled');
 return value;
}

async function offboardingArchive(t,app,ownerCookie) {
 const command=async(path,data,status=200,cookie=ownerCookie)=>{
  const response=await app.post('/api/auth/'+path,data,cookie);assert.equal(response.status,status,path);return response.json();
 };
 const setup=await fetch(app.origin+'/setup',{method:'POST',redirect:'manual',headers:{origin:app.origin,cookie:ownerCookie},body:new URLSearchParams({confirm:'yes'})});
 assert.equal(setup.status,303);
 assert.equal(setup.headers.get('location'),'/app');
 const leaver=await command('directory/onboard',{email:'leaver@northwind.example.com',name:'Sam Reed'},201);
 await app.signIn('/app/account','leaver@northwind.example.com');
 const provision=async(name,host)=>{
  const edge=await scimServer(t);
  const {id}=await command('company-apps/create',{name,entityId:'https://'+host,acsUrl:'https://'+host+'/acs'},201);
  const connect=cookie=>command('provisioning/connect',{appId:id,baseUrl:edge.url+'/scim/v2',token:edge.token},201,cookie);
  await connect();
  await command('company-apps/assign',{appId:id,principalType:'person',principalId:leaver.id});
  return {id,edge,connect};
 };
 const verified=await provision('Verified SCIM app','verified.example.com');
 const pending=await provision('Pending SCIM app','pending.example.com');
 const appIds=[verified.id,pending.id];
 await awaitScim(async()=>{
  const response=await app.get('/api/auth/company-apps',{cookie:ownerCookie});assert.equal(response.status,200);
  return (await response.json()).companyApps.filter(item=>appIds.includes(item.id)&&item.obligations.some(job=>job.subject_id===leaver.id&&job.state==='verified')).length;
 },count=>count===appIds.length);
 const plan=async cookie=>{
  const response=await app.get('/api/auth/directory?state=terminated',{cookie});assert.equal(response.status,200);
  return (await response.json()).people.find(person=>person.id===leaver.id)?.offboarding;
 };
 const pendingApp=result=>result?.apps.find(item=>item.appId===pending.id);
 pending.edge.lose(503,'PATCH');
 await command('directory/edit',{personId:leaver.id,state:'terminated'});
 const beforeRestore=await awaitScim(()=>plan(ownerCookie),result=>result?.apps.find(item=>item.appId===verified.id)?.status==='verified'&&pendingApp(result)?.status==='pending'&&pendingApp(result)?.dispatchedAt!==null);
 const peoplePage=await app.get('/app/people',{cookie:ownerCookie});assert.equal(peoplePage.status,200);
 const html=await peoplePage.text();
 assert.match(html,/Verified SCIM app<\/strong> <span class="data-meta">Removal verified/);
 assert.match(html,/Pending SCIM app<\/strong> <span class="data-meta">Pending verification/);

 return async cookie=>{
  const restored=await plan(cookie);
  assert.deepEqual(restored,{...beforeRestore,apps:beforeRestore.apps.map(item=>item.appId===pending.id?{...item,status:'needs_attention'}:item)});
  const writes=pending.edge.writes().length;
  await pending.connect(cookie);
  const resolved=await awaitScim(()=>plan(cookie),result=>pendingApp(result)?.status==='verified');
  assert.equal(pendingApp(resolved).dispatchedAt,pendingApp(beforeRestore).dispatchedAt);
  assert.equal(pending.edge.writes().length,writes,'reconnect verifies removal by reading the existing account');
 };
}

// A root-installation loss rehearsal using the emitted Worker, its real D1
// outbox, rer's archive engine and the supported local recovery command.
export async function continuityDrill(t) {
 const app=await openApp();t.after(()=>app.close());
 await app.pause();app.vars.OWNER_EMAIL=ownerEmail;
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 for(const name of checkoutFiles)await cp(join(root,name),join(app.directory,name),{recursive:true,errorOnExist:true,force:false});
 await app.resume();await app.claim();
 const runtime={origin:app.origin,call:(path,{method='GET',data,cookie}={})=>method==='POST'?app.post(path,data,cookie):app.get(path,cookie?{cookie}:{})};
 const owner=await register(runtime,await app.signIn()),spare=await register(runtime,owner.cookie);
 const invited=await app.post('/api/auth/people/invite',{email:workerEmail,name:'Synthetic continuity worker'},owner.cookie);assert.equal(invited.status,201);
 const worker=await register(runtime,await app.signIn('/app/account',workerEmail));
 const checkRestoredOffboarding=await offboardingArchive(t,app,spare.cookie);
 const companyApp=await app.post('/api/auth/company-apps/create',{name:'Continuity payroll',entityId:'https://payroll.example.com',acsUrl:'https://payroll.example.com/acs'},owner.cookie);
 assert.equal(companyApp.status,201);
 const draft={appId:(await companyApp.json()).id,ranges:['192.0.2.0/24','2001:db8::/32']};
 const zonePath='/api/auth/company-apps/network-zone';
 const preview=await app.post(zonePath+'/preview',draft,owner.cookie);
 assert.equal(preview.status,200);
 assert.equal((await app.post(zonePath+'/publish',{...draft,digest:(await preview.json()).digest},owner.cookie)).status,200);
 const readZone=async cookie=>{
  const response=await app.get('/api/auth/company-apps',{cookie});
  assert.equal(response.status,200);
  return (await response.json()).companyApps.find(entry=>entry.id===draft.appId)?.networkZone;
 };
 const originalZone=await readZone(owner.cookie);
 assert.deepEqual(originalZone.ranges,draft.ranges);
 assert.ok(originalZone.revision);
 assert.equal((await app.post('/api/auth/profile/display-language',{language:'es'},owner.cookie)).status,200);
 assert.equal((await app.post('/api/auth/profile/display-language',{language:'ar'},worker.cookie)).status,200);
 const workerId=(await(await app.get('/api/auth/me',{cookie:worker.cookie})).json()).user.id;
 const saveDirectory=async(path,data,status)=>{
  const result=await app.post('/api/auth/'+path,data,owner.cookie);assert.equal(result.status,status,path);return result.json();
 };
 await saveDirectory('directory/attributes',{name:'team_assignment',label:'Team assignment',type:'choice',choices:['wholesale','retail'],visibility:'admin'},201);
 await saveDirectory('directory/source',{source:'hr',records:[{sourceId:'continuity-worker',personId:workerId,fields:{'x.team_assignment':'retail'}}]},200);
 await saveDirectory('directory/edit',{personId:workerId,set:{'x.team_assignment':'wholesale'}},200);
 const group=await saveDirectory('groups/create',{name:'Wholesale operations'},201);
 await saveDirectory('groups/rule',{groupId:group.id,rule:{match:'all',conditions:[{field:'x.team_assignment',op:'eq',value:'wholesale'}]}},200);
 const directorySnapshot=async cookie=>{
  const directory=await app.get('/api/auth/directory?q='+workerEmail,{cookie});assert.equal(directory.status,200);
  const {attributes,people}=await directory.json();assert.equal(people.length,1);
  const groups=await app.get('/api/auth/directory/groups',{cookie});assert.equal(groups.status,200);
  return {attribute:attributes.find(item=>item.key==='x.team_assignment'),field:people[0].fields['x.team_assignment'],
   group:(await groups.json()).groups.find(item=>item.id===group.id)};
 };
 const beforeLoss=await directorySnapshot(owner.cookie);
 assert.deepEqual(beforeLoss.attribute,{key:'x.team_assignment',label:'Team assignment',type:'choice',choices:['wholesale','retail'],visibility:'admin',employeeEditable:false,standard:false});
 assert.deepEqual(beforeLoss.field,{value:'wholesale',source:'manual',also:[{source:'hr',value:'retail'}]});
 assert.deepEqual(beforeLoss.group.members.map(member=>[member.id,member.via]),[[workerId,'rule']]);
 const run=async(entry,args,label)=>{
  let result;
  try {result={...(await execute(process.execPath,[entry,...args],{cwd:app.directory,env:commandEnv,maxBuffer:8*1024*1024})),code:0};}
  catch(error){result={code:error.code,stdout:error.stdout||'',stderr:error.stderr||''};}
  // Never attach CLI logs, URLs, cookies or private configuration to failures.
  assert.equal(result.code,0,label+' must succeed');return result.stdout+'\n'+result.stderr;
 };
 const cli=(...args)=>run(join(root,'node_modules/@runeditrun/rer/global/rer.mjs'),args,'rer '+args[0]);
 const installRecovery=async()=>{
  const output=await run(join(app.directory,'scripts/auth-recovery.mjs'),['--local'],'local recovery installation');
  const path=join(app.directory,'.rer/local/recovery-token'),token=(await readFile(path,'utf8')).trim();
  assert.equal((await stat(path)).mode&0o777,0o600,'recovery file is private');
  assert.ok(token.length>=43,'local recovery has a random token');
  assert.ok(!output.includes(token),'recovery command never prints its token');return token;
 };

 const archivedProof=await app.post('/auth/identity/email/request',{email:workerEmail}),archivedLink=await app.link();
 assert.equal(archivedProof.status,202);
 await app.pause();const preLossToken=await installRecovery();
 await cli('export','--output','exports/synthetic-auth-12.rer');
 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 let manifest;let rows=0;const zones=[];
 for await(const record of fileRecords(join(app.directory,'exports/synthetic-auth-12.rer'))) {
  if(record.kind==='manifest')manifest=record;
  if(record.kind==='part'){
   assert.ok(!JSON.stringify(record.items).includes(preLossToken),'archive carries no emergency token');
   rows+=record.items.filter(item=>item.kind==='row'&&item.table==='oa_operators').length;
   zones.push(...record.items.filter(item=>item.kind==='row'&&item.table==='auth_network_zones').map(item=>item.row));
  }
 }
 assert.ok(manifest&&rows>=2,'the real archive contains the scoped test accounts');
 assert.deepEqual(zones,[{app_id:draft.appId,ranges:JSON.stringify(originalZone.ranges),revision:originalZone.revision}]);
 assert.ok(!manifest.tables.some(table=>['auth_sessions','auth_recovery_tokens','auth_signing_keys','auth_saml_keys','auth_settings','auth_scim_connectors'].includes(table.name)),'archive is not live session or private-key authority');
 await app.resume();
 assert.equal((await app.post('/api/auth/recovery/token',{token:preLossToken},worker.cookie)).status,403,'ordinary worker cannot redeem installation recovery');
 assert.equal((await app.get('/exports/synthetic-auth-12.rer')).status,404,'offline archive is never a public download');

 // Rehearse installation loss through the public CLI. Private configuration is
 // restored from separate operator custody, as required by the import engine.
 await app.pause();await cli('reset','--yes');
 assert.equal(await lstat(join(app.directory,'.dev.vars')).catch(()=>null),null);
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 await cli('import','--input','exports/synthetic-auth-12.rer','--yes');
 // Check the worker's restored data without treating the archive as admission.
 await cli('export','--output','exports/restored.rer');
 const staffRows=[];
 for await(const record of fileRecords(join(app.directory,'exports/restored.rer'))) {
  if(record.kind==='part')staffRows.push(...record.items.filter(item=>item.kind==='row'&&
   ['auth_display_languages','oa_operators','oa_invitation_cancellations'].includes(item.table)));
 }
 assert.ok(staffRows.some(({table,row})=>table==='auth_display_languages'&&row.person_id===workerId&&row.language==='ar'));
 assert.ok(staffRows.some(({table,row})=>table==='oa_operators'&&row.id===workerId&&row.status==='inactive'));
 assert.ok(staffRows.some(({table,row})=>table==='oa_invitation_cancellations'&&row.operator_id===workerId));
 await app.resume();
 assert.equal((await app.get('/api/auth/me',{cookie:owner.cookie})).status,401,'archived directory never restores a live owner session');
 assert.equal((await app.get('/api/auth/me',{cookie:worker.cookie})).status,401);
 const held=await authenticate(runtime,worker.key);
 assert.equal(held.response.status,403);assert.equal((await held.response.json()).error,'account_unavailable');
 const restored=await app.signIn();
 const displayLanguage=async cookie=>(await (await app.get('/api/auth/me',{cookie})).json()).displayLanguage;
 assert.equal(await displayLanguage(restored),'es','the restored owner uses the archived preference without a preview cookie');
 assert.equal((await app.post('/api/auth/recovery/token',{token:preLossToken},restored)).status,400,'archive cannot reactivate the pre-loss emergency token');
 assert.equal((await app.post('/auth/passkeys/register/options',{},restored)).status,403,'restored email alone cannot replace the lost factors');

 await app.pause();const recovery=await installRecovery();await app.resume();
 const lastProof=await app.link();
 assert.equal((await app.post('/auth/identity/email/request',{email:workerEmail})).status,202);
 assert.ok((await app.link()).href===lastProof.href,'held staff receive no new proof');
 // Capture an unfinished public email proof before recovery. Its later replay
 // must fail just like the consumed emergency token and the two lost factors.
 const pending=await app.post('/auth/identity/email/request',{email:ownerEmail}),pendingLink=await app.link();
 const completed=await app.post('/api/auth/recovery/token',{token:recovery},restored);assert.equal(completed.status,200);
 const emergencyNotices=await(await app.get('/api/auth/notices',{cookie:restored})).json();assert.ok(emergencyNotices.some(n=>n.recovery_id===null),'emergency recovery retains a credential-free notice');
 assert.equal((await app.post('/api/auth/recovery/token',{token:recovery},restored)).status,400);
 assert.equal((await(await app.get('/api/auth/notices',{cookie:restored})).json()).length,emergencyNotices.length,'replayed emergency authority sends no second notice');
 assert.equal((await app.post('/auth/identity/email/confirm',{token:pendingLink.searchParams.get('token')},cookieOf(pending))).status,400);
 for(const key of [owner.key,spare.key])assert.equal((await authenticate(runtime,key)).response.status,400,'restored lost hardware cannot sign in after owner recovery');
 assert.equal((await app.get('/api/auth/people',{cookie:restored})).status,403,'emergency redemption still needs replacement hardware enrollment');
 const replacement=await register(runtime,restored);
 const peopleResponse=await app.get('/api/auth/people',{cookie:replacement.cookie});assert.equal(peopleResponse.status,200);
 const people=await peopleResponse.json();assert.ok(people.some(p=>p.email===ownerEmail)&&people.some(p=>p.email===workerEmail),'owner can administer the restored root directory');
 assert.deepEqual(await readZone(replacement.cookie),originalZone,'restore keeps the app’s published network ranges and revision');
 assert.deepEqual(await directorySnapshot(replacement.cookie),beforeLoss,'the archive restores the field definition, source values, rule and membership');
 assert.equal((await authenticate(runtime,replacement.key)).response.status,200);
 await checkRestoredOffboarding(replacement.cookie);
 const current=async()=> {
  const response=await app.get('/api/auth/people',{cookie:replacement.cookie});assert.equal(response.status,200);
  const rows=(await response.json()).filter(p=>p.email===workerEmail);
  assert.equal(rows.length,1);assert.equal(rows[0].id,workerId);return rows[0];
 };
 const heldWorker=await current();
 assert.equal(heldWorker.status,'inactive');
 assert.ok(Number.isInteger(heldWorker.reinviteVersion));
 const invite=version=>app.post('/api/auth/people/reinvite',{personId:workerId,email:workerEmail,version},replacement.cookie);
 const suspended=await app.post('/api/auth/directory/edit',{personId:workerId,state:'active'},replacement.cookie);
 assert.equal(suspended.status,409);
 assert.equal((await app.post('/api/auth/people/invite',{email:workerEmail},replacement.cookie)).status,409);
 assert.equal((await invite(heldWorker.reinviteVersion)).status,201);
 assert.equal((await current()).status,'invited');
 const cancelled=await app.post('/auth/identity/email/request',{email:workerEmail}),cancelledLink=await app.link();
 assert.equal(cancelled.status,202);
 assert.equal((await app.post('/api/auth/people/suspend',{personId:workerId},replacement.cookie)).status,200);
 assert.equal((await invite(heldWorker.reinviteVersion)).status,409,'an old form cannot reopen a cancelled invitation');
 const again=await current();
 assert.equal(again.status,'inactive');
 assert.equal((await invite(again.reinviteVersion)).status,201);
 for(const [start,link,reason] of [[archivedProof,archivedLink,'invalid_challenge'],[cancelled,cancelledLink,'email_proof_stale']]) {
  const denied=await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')},cookieOf(start));
  assert.equal(denied.status,400);assert.equal((await denied.json()).error,reason);
 }
 assert.equal((await current()).status,'invited');
 const admitted=await app.signIn('/app/account',workerEmail);
 assert.equal(await displayLanguage(admitted),'ar');
 const me=(await (await app.get('/api/auth/me',{cookie:admitted})).json()).user;
 assert.deepEqual([me.id,me.role],[workerId,'member']);
 assert.equal((await current()).status,'active');
 assert.equal((await app.get('/api/auth/me',{cookie:worker.cookie})).status,401);
 assert.equal((await authenticate(runtime,worker.key)).response.status,400);
 const renewed=await register(runtime,admitted);
 assert.equal((await authenticate(runtime,renewed.key)).response.status,200);
 assert.deepEqual(await directorySnapshot(replacement.cookie),beforeLoss);
 await app.pause();const freshRecovery=await installRecovery();await app.resume();
 assert.equal((await app.post('/api/auth/recovery/token',{token:freshRecovery},renewed.cookie)).status,403);
 assert.equal((await app.post('/api/auth/people/suspend',{personId:workerId},replacement.cookie)).status,200);
 const ordinary=await current();
 assert.equal(ordinary.status,'inactive');assert.equal(ordinary.reinviteVersion,null);
 assert.equal((await authenticate(runtime,renewed.key)).response.status,403);
 t.diagnostic('MEASURED root-only CLI archive/reset/restore, separate private configuration custody, real outbox email proof, owner-only local recovery, replacement hardware, dead archived sessions, old-token and lost-factor replay refusal');
 t.diagnostic('UNMEASURED isolated employer-owner archive/restore (AUTH-TRANSFER-002), remotely hosted issuer disaster recovery (AUTH-OPS-001); AUTH-IDENTITY-001 explicitly permits the local owner emergency token, and this rehearsal grants no new recovery authority');
}
