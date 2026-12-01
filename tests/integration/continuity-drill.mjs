import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {cp,writeFile,readFile,stat,lstat} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {openApp,cookieOf} from './runtime.mjs';
import {register,authenticate} from '../auth/webauthn.mjs';

const execute=promisify(execFile),root=fileURLToPath(new URL('../../',import.meta.url));
// A copied checkout owns its operation lease, independently of rer verify.
const commandEnv={...process.env,CI:'true',WRANGLER_SEND_METRICS:'false',RER_SERVER_JOURNEY:'1'};
delete commandEnv.RER_LOCAL_OPERATION;
const ownerEmail='synthetic-auth-10@emergency.example.com',workerEmail='synthetic-auth-11@company.example.com';
const clinicField='x.base_clinic';
const varsText=vars=>Object.entries(vars).map(([key,value])=>`${key}=${value}`).join('\n')+'\n';
const checkoutFiles=['package.json','edition.json','rer-project.json','rer-setup.json','wrangler.jsonc','scripts','src','public','migrations','deploy.json','composition.lock.json','.node-version','OPERATIONS.json','OPERATIONS.md','ACCEPTANCE.md','RUN-LOCALLY.md','SEED-COMMAND-CONTRACT.md','AUTH-COMMANDS.md','pnpm-lock.yaml'];

async function readArchive(path,omittedToken) {
 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 let manifest;
 const rows=new Map();
 for await(const record of fileRecords(path)) {
  if(record.kind==='manifest')manifest=record;
  for(const item of record.kind==='part'?record.items:[]) {
   assert.ok(!JSON.stringify(item).includes(omittedToken),'archive carries no emergency token');
   if(item.kind!=='row')continue;
   if(!rows.has(item.table))rows.set(item.table,[]);
   rows.get(item.table).push(JSON.stringify([item.rowid,item.row]));
  }
 }
 assert.ok(manifest,'the CLI wrote an archive manifest');
 return {manifest,rows};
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
 const finished=await fetch(app.origin+'/setup',{method:'POST',redirect:'manual',headers:{origin:app.origin,cookie:owner.cookie,'content-type':'application/x-www-form-urlencoded'},body:'confirm=yes'});
 assert.equal(finished.status,303);
 const invited=await app.post('/api/auth/people/invite',{email:workerEmail,name:'Synthetic continuity worker'},owner.cookie);assert.equal(invited.status,201);
 const worker=await register(runtime,await app.signIn('/app/account',workerEmail));
 const managerId=(await (await app.get('/api/auth/me',{cookie:worker.cookie})).json()).user.id;
 const adminPost=async(path,data,status=200)=>{
  const response=await app.post('/api/auth/'+path,data,owner.cookie);
  assert.equal(response.status,status,path);
  return response.json();
 };
 assert.equal((await adminPost('directory/attributes',{name:'base_clinic',label:'Primary clinic',type:'choice',choices:['headingley','horsforth'],visibility:'admin'},201)).key,clinicField);
 const inside=await adminPost('directory/onboard',{name:'Headingley practitioner',email:'inside@brightpath.example',kind:'employee',set:{[clinicField]:'headingley'}},201);
 const outside=await adminPost('directory/onboard',{name:'Horsforth practitioner',email:'outside@brightpath.example',kind:'employee',set:{[clinicField]:'horsforth'}},201);
 const group=await adminPost('groups/create',{name:'Headingley clinic'},201);
 const rule={match:'all',conditions:[{field:clinicField,op:'eq',value:'headingley'}]};
 await adminPost('groups/rule',{groupId:group.id,rule});
 const preview=await adminPost('roles/preview',{kind:'grant',roleId:'manager',personId:managerId,resources:{view:{groups:[group.id]},edit:{}}});
 await adminPost('roles/apply',{previewId:preview.previewId});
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

 await app.pause();const preLossToken=await installRecovery();
 await cli('export','--output','exports/synthetic-auth-12.rer');
 const before=await readArchive(join(app.directory,'exports/synthetic-auth-12.rer'),preLossToken);
 for(const table of ['oa_operators','auth_attribute_defs','auth_person_fields','auth_groups','auth_group_members','auth_role_grants','auth_passkeys']) {
  assert.ok(before.rows.get(table)?.length,`archive includes populated ${table}`);
 }
 assert.ok(!before.manifest.tables.some(table=>['auth_sessions','auth_recovery_tokens','auth_signing_keys','auth_saml_keys','auth_settings'].includes(table.name)),'archive is not live session or private-key authority');
 await app.resume();
 assert.equal((await app.post('/api/auth/recovery/token',{token:preLossToken},worker.cookie)).status,403,'ordinary worker cannot redeem installation recovery');
 assert.equal((await app.get('/exports/synthetic-auth-12.rer')).status,404,'offline archive is never a public download');

 // Rehearse installation loss through the public CLI. Private configuration is
 // restored from separate operator custody, as required by the import engine.
 await app.pause();await cli('reset','--yes');
 assert.equal(await lstat(join(app.directory,'.dev.vars')).catch(()=>null),null);
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 await cli('import','--input','exports/synthetic-auth-12.rer','--yes');
 // Re-export before new sign-ins change counters, history or other portable
 // fields. This compares every row without printing any contents on failure.
 await cli('export','--output','exports/restored.rer');
 const after=await readArchive(join(app.directory,'exports/restored.rer'),preLossToken);
 assert.deepEqual(after.manifest.tables.map(table=>table.name),before.manifest.tables.map(table=>table.name));
 for(const {name} of before.manifest.tables) {
  const original=before.rows.get(name)??[],restoredRows=after.rows.get(name)??[];
  if(name==='auth_grant_maps') {
   assert.equal(restoredRows.length,original.length+1,'the second export adds a signed grant map');
   assert.ok(original.every(row=>restoredRows.includes(row)),'existing signed grant maps survive import');
  } else {
   assert.ok(JSON.stringify(restoredRows.sort())===JSON.stringify(original.sort()),`all archived fields survive in ${name}`);
  }
 }
 await app.resume();
 assert.equal((await app.get('/api/auth/me',{cookie:owner.cookie})).status,401,'archived directory never restores a live owner session');
 assert.equal((await app.get('/api/auth/me',{cookie:worker.cookie})).status,401,'the scoped account also needs a new session');
 const ownerPasskey=await authenticate(runtime,owner.key);
 assert.equal(ownerPasskey.response.status,200,'existing owner passkey signs in after restore');
 const ownerSession=cookieOf(ownerPasskey.response);
 const directoryResponse=await app.get('/api/auth/directory?f.'+clinicField+'=headingley',{cookie:ownerSession});
 assert.equal(directoryResponse.status,200);
 const directory=await directoryResponse.json();
 assert.deepEqual(directory.people.map(person=>person.id),[inside.id]);
 assert.equal(directory.people[0].fields[clinicField].value,'headingley');
 assert.equal(directory.attributes.find(attribute=>attribute.key===clinicField)?.label,'Primary clinic');
 const groupsResponse=await app.get('/api/auth/directory/groups',{cookie:ownerSession});
 assert.equal(groupsResponse.status,200);
 const restoredGroup=(await groupsResponse.json()).groups.find(entry=>entry.id===group.id);
 assert.deepEqual(restoredGroup.rule,rule);
 assert.deepEqual(restoredGroup.members.map(person=>[person.id,person.via]),[[inside.id,'rule']]);

 const managerPasskey=await authenticate(runtime,worker.key);
 assert.equal(managerPasskey.response.status,200,'existing manager passkey signs in after restore');
 const managerSession=cookieOf(managerPasskey.response);
 const account=await app.get('/app',{cookie:managerSession});
 assert.equal(account.status,200);
 assert.match(await account.text(),/href="\/app\/roles"/);
 const roster=await app.get('/app/roles',{cookie:managerSession});
 assert.equal(roster.status,200);
 const rosterHtml=await roster.text();
 assert.match(rosterHtml,/Headingley practitioner/);
 assert.doesNotMatch(rosterHtml,/Horsforth practitioner|Open an employee recovery case|Export scoped people/);
 for(const path of ['/app/people','/app/apps','/api/auth/roles/people?personId='+outside.id,'/api/auth/roles/export']) {
  assert.equal((await app.get(path,{cookie:managerSession})).status,403,path);
 }
 const restored=await app.signIn();
 assert.equal((await app.post('/api/auth/recovery/token',{token:preLossToken},restored)).status,400,'archive cannot reactivate the pre-loss emergency token');
 assert.equal((await app.post('/auth/passkeys/register/options',{},restored)).status,403,'restored email alone cannot replace the lost factors');

 await app.pause();const recovery=await installRecovery();await app.resume();
 const workerEmailSession=await app.signIn('/app/account',workerEmail);
 assert.equal((await app.post('/api/auth/recovery/token',{token:recovery},workerEmailSession)).status,403);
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
 assert.equal((await authenticate(runtime,replacement.key)).response.status,200);
 t.diagnostic('MEASURED root-only CLI archive/reset/restore/re-export, round-trip of archived rows, existing passkeys, custom directory values, rule membership, read-only Manager scope, separate private configuration custody, real outbox email proof, owner-only local recovery, replacement hardware, dead archived sessions, old-token and lost-factor replay refusal');
 t.diagnostic('UNMEASURED isolated employer-owner archive/restore (AUTH-TRANSFER-002), remotely hosted issuer disaster recovery (AUTH-OPS-001); AUTH-IDENTITY-001 explicitly permits the local owner emergency token, and this rehearsal grants no new recovery authority');
}
