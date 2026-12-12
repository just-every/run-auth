import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {promisify} from 'node:util';
import {cp,readFile,writeFile,lstat} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {openApp,cookieOf} from './runtime.mjs';
import {register,authenticate} from '../auth/webauthn.mjs';
import {decide,submitRequest} from '../auth/access-decisions-flow.mjs';
const execute=promisify(execFile),root=fileURLToPath(new URL('../../',import.meta.url));
// A copied checkout owns its operation lease, independently of rer verify.
const commandEnv={...process.env,CI:'true',WRANGLER_SEND_METRICS:'false',RER_SERVER_JOURNEY:'1'};
delete commandEnv.RER_LOCAL_OPERATION;
const varsText=vars=>Object.entries(vars).map(([key,value])=>`${key}=${value}`).join('\n')+'\n';

async function archiveInstallation(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 for(const name of ['package.json','edition.json','rer-project.json','rer-setup.json','wrangler.jsonc','scripts','src','public','migrations','deploy.json','composition.lock.json','.node-version','OPERATIONS.json','OPERATIONS.md','ACCEPTANCE.md','RUN-LOCALLY.md','SEED-COMMAND-CONTRACT.md','AUTH-COMMANDS.md','pnpm-lock.yaml'])await cp(join(root,name),join(app.directory,name),{recursive:true,errorOnExist:true,force:false});
 const runtime={origin:app.origin,call:(path,{method='GET',data,cookie}={})=>method==='POST'?app.post(path,data,cookie):app.get(path,cookie?{cookie}:{})};
 const cli=async(args,expected=0)=>{
  let result;
  try {result={...(await execute(process.execPath,[join(root,'node_modules/@runeditrun/rer/global/rer.mjs'),...args],{cwd:app.directory,env:commandEnv,maxBuffer:8*1024*1024})),code:0};}
  catch(error){result={code:error.code,stdout:error.stdout||'',stderr:error.stderr||''};}
  // Commands must never print generated private configuration. Keep only the
  // contract diagnostic in assertion output, without its arbitrary log body.
  assert.equal(result.code,expected,'rer '+args[0]+' exit '+result.code+' expected '+expected+'; '+String(result.stdout+'\n'+result.stderr).replace(/[A-Za-z0-9_+\/-]{35,}/g,'[value]').slice(-1400));
  return result.stdout+'\n'+result.stderr;
 };
 return {app,runtime,cli};
}

export async function erasurePortability(t) {
 const {app,runtime,cli}=await archiveInstallation(t);
 const owner=await register(runtime,await app.signIn());
 let commandCookie=owner.cookie;
 const finishedSetup=await fetch(app.origin+'/setup',{method:'POST',redirect:'manual',
  headers:{origin:app.origin,cookie:commandCookie},body:new URLSearchParams({confirm:'yes'})});
 assert.equal(finishedSetup.status,303);
 assert.equal(finishedSetup.headers.get('location'),'/app');
 const command=async(path,data,status=200)=>{const response=await app.post('/api/auth/'+path,data,commandCookie);assert.equal(response.status,status,path+' '+await response.clone().text());return response.json();};
 const methods=async()=>{
  const response=await app.get('/app/methods',{cookie:commandCookie});
  assert.equal(response.status,200);
  return response.text();
 };
 const brandingRevision=async()=>{
  const match=(await methods()).match(/name="revision" value="([^"]*)"/);
  assert.ok(match,'Sign-in methods includes the branding revision');
  return match[1];
 };
 const previewBranding=async(name,welcome)=>command('signin-branding/preview',{revision:await brandingRevision(),name,welcome});
 const publishBranding=async(name,welcome)=>{
  await previewBranding(name,welcome);
  await command('signin-branding/publish',{revision:await brandingRevision()});
 };
 await command('erasure/policy',{confirm:true,automaticDeletion:false,honorLegalHolds:true});
 const workerEmail='worker@northwind.example.com';
 const worker=await command('directory/onboard',{email:'worker@northwind.example.com',name:'Morgan Ellis',kind:'contractor',set:{department:'Engineering'}},201);
 const factor=await register(runtime,await app.signIn('/app/account','worker@northwind.example.com'));
 const secondFactor=await register(runtime,factor.cookie);
 const pilot=await command('groups/create',{name:'Password pilot'},201);
 const password='synthetic-archive-password';
 for(const email of [app.vars.OWNER_EMAIL,'worker@northwind.example.com']) {
  await command('groups/add',{groupId:pilot.id,email});
 }
 await command('factors/password/group',{groupId:pilot.id,enabled:true});
 for(const cookie of [owner.cookie,secondFactor.cookie]) {
  assert.equal((await app.post('/api/auth/factors/password/set',{password,confirmation:password},cookie)).status,200);
 }
 const ownerPasswordLogin=()=>app.post('/auth/identity/password',{email:app.vars.OWNER_EMAIL,password});
 assert.equal((await ownerPasswordLogin()).status,200);
 await command('directory/attributes',{name:'archive_shift',label:'Archive shift',type:'choice',choices:['day','closing'],visibility:'admin'},201);
 const retained=await command('directory/onboard',{email:'retained@northwind.example.com',name:'Retained worker',invite:false,set:{'x.archive_shift':'closing'}},201);
 await command('profile/display-language',{language:'es'});
 assert.equal((await app.post('/api/auth/profile/display-language',{language:'ar'},factor.cookie)).status,200);
 const previous={name:'Northwind',welcome:'Welcome to Northwind.'};
 const published={name:'Northwind and Partners',welcome:'Welcome to the Northwind team.'};
 const draft={name:'Private brand preview',welcome:'Welcome to the preview.'};
 await publishBranding('Old Northwind',`Contact ${workerEmail} for help.`);
 await publishBranding(previous.name,previous.welcome);
 await previewBranding('Old draft',`Ask ${workerEmail} for help.`);
 const preErasureRevision=await brandingRevision();
 // Rotation and archive custody use real public doors; only the remote SCIM
 // service is a test edge. Neither the old nor replacement secret is portable.
 const {scimServer}=await import('../auth/scim-server.mjs'),edge=await scimServer(t,'synthetic-auth-20');
 const company=await command('company-apps/create',{name:'Archive credential custody',entityId:'https://archive.example.com',acsUrl:'https://archive.example.com/acs'},201);
 const oidc=await command('oidc-apps/create',{name:'Portable device policy',authMethod:'none',redirectUris:app.origin+'/callback'},201);
 await command('devices/policy',{appId:oidc.id,enabled:true,maxAgeSeconds:125});
 const {issuer,pairing}=await command('devices/pair/start',{});
 const connector=join(root,'public/auth-assets/linux-device.mjs');
 const {stdout}=await execute(process.execPath,[connector,'pair',issuer,pairing],{
  env:{...commandEnv,XDG_STATE_HOME:join(app.directory,'device-state')},
 });
 await command('devices/pair/finish',{label:'Local archive test laptop',pairing,response:stdout.trim()},201);
 await command('provisioning/connect',{appId:company.id,baseUrl:edge.url+'/scim/v2',token:'synthetic-auth-20'},201);
 await command('provisioning/rotate',{appId:company.id,token:'synthetic-auth-21'});edge.token='synthetic-auth-21';
 const stagedKey=await command('keys/stage',{},201);assert.ok(stagedKey.kid);
 const now=Date.now(),ownerId=(await (await app.get('/api/auth/me',{cookie:commandCookie})).json()).user.id;await command('reviews/create',{name:'Portable quarterly snapshot',reviewerId:ownerId,periodStart:now-86400000,periodEnd:now-1000,dueAt:now+86400000,intervalMonths:3},201);
 const sshGroup=await command('groups/create',{name:'Archive engineers'},201);
 await command('groups/add',{groupId:sshGroup.id,personId:ownerId});
 const sshName='Archive Linux servers';
 const sshTarget=await command('ssh/create',{name:sshName,groupId:sshGroup.id},201);
 const sshModel=async()=> (await app.get('/api/auth/ssh',{cookie:commandCookie})).json();
 const sshBefore=await sshModel();
 assert.ok(sshBefore.caReady&&sshBefore.caPublicKey);
 const recipe={name:'Password app archive custody',launchUrl:'https://inventory.example.com/login?company=archive',usernameSelector:'input[name="login"]',passwordSelector:'#password'};
 const passwordApp=await command('company-apps/swa/create',recipe,201);
 const signIn={username:randomBytes(18).toString('base64url'),password:randomBytes(24).toString('base64url')};
 await command('company-apps/assign',{appId:passwordApp.id,principalType:'person',principalId:ownerId});
 await command('launcher/swa/save',{appId:passwordApp.id,...signIn});
 for(const path of ['/api/auth/activity','/auth-assets/auth-ui.js','/auth-assets/decisions-ui.js','/auth-assets/retention-ui.js']) {
  const response=await app.get(path,{cookie:commandCookie});assert.equal(response.status,200);const body=await response.text();
  for(const secret of ['synthetic-auth-20','synthetic-auth-21'])assert.ok(!body.includes(secret),'rotation credentials absent from logs and assets');
 }
 await app.pause();await cli(['export','--output','exports/before-erasure.rer']);await app.resume();
 const preview=await command('erasure/preview',{kind:'person',target:worker.id});await command('erasure/confirm',{previewId:preview.id,confirmation:'ERASE',confirmRemoteDeletion:true});
 assert.ok(preview.stores.some(row=>row.store==='auth_signin_branding'&&row.anonymized===1));
 assert.ok(!(await methods()).includes(workerEmail),'erasure removes private copy containing the erased email');
 assert.match(await (await app.get('/signin')).text(),/Welcome to Northwind\./);
 assert.equal((await command('signin-branding/rollback',{revision:preErasureRevision},409)).error,'signin_branding_changed');
 assert.equal((await command('signin-branding/rollback',{revision:await brandingRevision()},409)).error,'signin_branding_no_rollback');
 await publishBranding(published.name,published.welcome);
 await previewBranding(draft.name,draft.welcome);
 const archivedRevision=await brandingRevision();
 const revocations=(await (await app.get('/api/auth/activity',{cookie:commandCookie})).json()).find(row=>row.event==='erasure_credentials_revoked');
 assert.ok(revocations);const revocationAudit=JSON.parse(revocations.detail);assert.equal(revocationAudit.counts.passkeys,2);assert.equal(revocationAudit.counts.passwords,1);assert.ok(!JSON.stringify(revocations).includes('worker@northwind.example.com'));assert.ok(!JSON.stringify(revocations).includes('Morgan Ellis'));
 await app.pause();await cli(['export','--output','exports/after-erasure.rer']);
 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 let before,after;
 const beforeLanguages=[];
 for await(const record of fileRecords(join(app.directory,'exports/before-erasure.rer'))) {
  if(record.kind==='manifest')before=record;
  if(record.kind==='part')beforeLanguages.push(...record.items.filter(item=>item.kind==='row'&&item.table==='auth_display_languages').map(item=>item.row));
 }
 const archived=[];
 for await(const record of fileRecords(join(app.directory,'exports/after-erasure.rer'))){if(record.kind==='manifest')after=record;if(record.kind==='part')archived.push(...record.items);}
 const archivedBranding=archived.find(item=>item.kind==='row'&&item.table==='auth_signin_branding')?.row;
 assert.deepEqual(archivedBranding,{
  singleton:1,revision:archivedRevision,draft:JSON.stringify(draft),published:JSON.stringify(published),previous:JSON.stringify(previous),
 });
 for(const secret of ['synthetic-auth-20','synthetic-auth-21'])assert.ok(!JSON.stringify(archived).includes(secret),'rotated credentials absent from the real archive');
 const credentialColumns=new Set(['private_key','encrypted_private','sealed_private','sealed_work','sealed_token','sealed_secret','sealed_secrets','sealed_credential','salt','verifier','secret_hash','token_hash']);
 for(const table of after.tables)assert.ok(table.columns.every(column=>!credentialColumns.has(column.name)),'private custody columns excluded from every portable store');
 assert.ok(after.excludedTables.includes('auth_swa_credentials'),'the manifest reports the excluded password credential store');
 assert.deepEqual(archived.find(item=>item.table==='auth_swa_apps'&&item.row.app_id===passwordApp.id)?.row,
  {app_id:passwordApp.id,username_selector:recipe.usernameSelector,password_selector:recipe.passwordSelector});
 assert.ok(!Object.values(signIn).some(value=>JSON.stringify(archived).includes(value)),'password sign-in values are absent from the real archive');
 assert.ok(after.tables.some(table=>table.name==='auth_review_schedules'),'review parents travel with their snapshots');
 assert.ok(after.excludedTables.includes('auth_ssh_ca'),'the SSH CA key stays with its installation');
 assert.deepEqual(archived.filter(item=>item.table==='auth_ssh_targets').map(item=>item.row),[{id:sshTarget.id,name:sshName,group_id:sshGroup.id}]);
 assert.deepEqual(beforeLanguages.sort((a,b)=>a.language.localeCompare(b.language)),[{person_id:worker.id,language:'ar'},{person_id:ownerId,language:'es'}]);
 assert.deepEqual(archived.filter(item=>item.kind==='row'&&item.table==='auth_display_languages').map(item=>item.row),[{person_id:ownerId,language:'es'}],'the archive retains only the surviving member’s language');
 assert.ok(after.excludedTables.includes('auth_linux_devices'),'the archive reports its local pairing exclusion');
 assert.deepEqual(archived.filter(item=>item.table==='auth_oidc_device_policies').map(item=>item.row),[{app_id:oidc.id,max_age_seconds:125}]);
 assert.ok(archived.some(item=>item.table==='auth_groups'&&item.row.id===pilot.id),'the group itself is portable');
 assert.ok(after.excludedTables.includes('auth_password_groups'),'the manifest reports that password opt-ins are excluded');
 assert.ok(after.excludedTables.includes('auth_password_credentials'),'the manifest reports that password verifiers are excluded');
 assert.ok(!after.tables.some(table=>table.name==='auth_password_credentials'));
 assert.equal(before.sourceIdentity,after.sourceIdentity);assert.ok(after.epoch>before.epoch);assert.ok(after.journal.length);
 assert.ok(!JSON.stringify(archived).includes('worker@northwind.example.com'),'every exported store omits erased email');
 assert.ok(archived.some(item=>item.table==='auth_activity'&&item.row.event==='erasure_completed'),'anonymous accountability is portable');
 await cli(['reset','--yes']);assert.equal(await lstat(join(app.directory,'.dev.vars')).catch(()=>null),null,'local reset removes private configuration');
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 const refused=await cli(['import','--input','exports/before-erasure.rer','--journal','exports/after-erasure.rer','--yes'],4);assert.match(refused,/erasure_epoch/);
 await cli(['import','--input','exports/after-erasure.rer','--yes']);await app.resume();
 const authenticated=await authenticate(runtime,owner.key);assert.equal(authenticated.response.status,200);
 const proof=await app.post('/auth/identity/email/request',{email:app.vars.OWNER_EMAIL},cookieOf(authenticated.response)),link=await app.link();
 const confirmed=await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')},cookieOf(proof));assert.equal(confirmed.status,200);
 commandCookie=cookieOf(confirmed);
 const people=await (await app.get('/api/auth/people',{cookie:commandCookie})).json();assert.ok(people.some(p=>p.email==='owner@example.com'));assert.ok(!people.some(p=>p.email===workerEmail));
 const directory=await (await app.get('/api/auth/directory?f.x.archive_shift=closing',{cookie:cookieOf(confirmed)})).json();
 assert.deepEqual(directory.attributes.find(field=>field.key==='x.archive_shift'),{key:'x.archive_shift',label:'Archive shift',type:'choice',choices:['day','closing'],visibility:'admin',employeeEditable:false,standard:false});
 assert.deepEqual(directory.people.map(person=>[person.id,person.fields['x.archive_shift']]),[[retained.id,{value:'closing',source:'manual',also:[]}]]);
 const publicSignIn=await (await app.get('/signin')).text(),privateMethods=await methods();
 assert.ok(publicSignIn.includes(published.name)&&publicSignIn.includes(published.welcome)&&!publicSignIn.includes(draft.name));
 assert.ok(privateMethods.includes(draft.name)&&privateMethods.includes(draft.welcome));
 assert.equal(await brandingRevision(),archivedRevision);
 await command('signin-branding/rollback',{revision:archivedRevision});
 const rolledBack=await (await app.get('/signin')).text();
 assert.ok(rolledBack.includes(previous.name)&&rolledBack.includes(previous.welcome)&&!rolledBack.includes(published.name));
 const restoredApps=await (await app.get('/api/auth/company-apps',{cookie:cookieOf(confirmed)})).json();
 assert.equal(restoredApps.companyApps.find(app=>app.id===oidc.id).oidc.deviceMaxAgeSeconds,125);
 const restoredDevices=await (await app.get('/api/auth/devices',{cookie:cookieOf(confirmed)})).json();
 assert.deepEqual(restoredDevices.devices,[],'device trust requires re-enrollment after import');
 const restored=await (await app.get('/api/auth/me',{cookie:cookieOf(confirmed)})).json();
 assert.equal(restored.password,null,'the receiving employer must opt in again');
 await command('factors/password/group',{groupId:pilot.id,enabled:true});
 const optedIn=await (await app.get('/api/auth/me',{cookie:commandCookie})).json();
 assert.equal(optedIn.password.canSet,true,'the restored group membership grants enrollment after opt-in');
 assert.equal(optedIn.password.configured,false,'restore never brings back a password verifier');
 assert.equal((await ownerPasswordLogin()).status,403);
 const restoredAudit=(await (await app.get('/api/auth/activity',{cookie:cookieOf(confirmed)})).json()).find(row=>row.event==='erasure_credentials_revoked'&&row.subject_id===revocationAudit.id);assert.deepEqual(JSON.parse(restoredAudit.detail),revocationAudit,'the product archive restore preserves the same opaque id and kind counts');
 assert.notEqual((await authenticate(runtime,factor.key)).response.status,200,'the erased passkey stays refused after the product archive restore');
 const sshRestored=await sshModel();
 assert.deepEqual(sshRestored.assigned,sshBefore.assigned,'the archive preserves the target and account principal');
 assert.deepEqual(sshRestored.managed,sshBefore.managed);
 assert.equal(sshRestored.caReady,false);
 assert.equal(sshRestored.caPublicKey,undefined);
 const sshPage=await app.get('/app/ssh',{cookie:commandCookie});
 assert.equal(sshPage.status,200);
 assert.match(await sshPage.text(),/Set up certificate authority/);
 const key=join(app.directory,'archive-ssh-key');
 await execute('ssh-keygen',['-q','-t','ed25519','-N','','-f',key]);
 const request={targetId:sshTarget.id,publicKey:await readFile(key+'.pub','utf8')};
 assert.equal((await app.post('/api/auth/ssh/options',request,commandCookie)).status,503);
 const setup=await app.post('/api/auth/ssh/setup-ca',{},cookieOf(authenticated.response));
 assert.equal(setup.status,403,'a replacement CA still requires fresh local email proof');
 await command('ssh/setup-ca',{},201);
 await command('ssh/setup-ca',{},409);
 const sshAfter=await sshModel();
 assert.ok(sshAfter.caReady&&sshAfter.caPublicKey&&sshAfter.caPublicKey!==sshBefore.caPublicKey);
 assert.deepEqual(sshAfter.managed,sshBefore.managed);
 const {transaction,message}=await command('ssh/options',request);
 const messageFile=join(app.directory,'archive-ssh-proof');
 await writeFile(messageFile,message,{mode:0o600});
 await execute('ssh-keygen',['-Y','sign','-f',key,'-n','auth-ssh',messageFile]);
 const certificate=await command('ssh/issue',{transaction,signature:await readFile(messageFile+'.sig','utf8')},201);
 assert.equal(certificate.principal,sshBefore.assigned[0].principal);

 // Hosting an isolated employer grants no authority to export its directory or
 // to restore over it. Keep the original identity/journal restore proof above.
 const tile=(await (await app.get('/api/auth/launcher',{cookie:commandCookie})).json()).apps.find(row=>row.id===passwordApp.id);
 assert.deepEqual([tile?.name,tile?.kind,tile?.launch,tile?.credentialSaved],[recipe.name,'swa',recipe.launchUrl,false]);
 const fill={pageUrl:recipe.launchUrl};
 assert.equal((await app.post('/api/auth/launcher/swa/fill',fill,commandCookie)).status,404,'the restored assignment needs credential re-entry');
 await command('launcher/swa/save',{appId:passwordApp.id,...signIn});
 const restoredRecipe=await command('launcher/swa/fill',fill);
 assert.deepEqual([restoredRecipe.pageUrl,restoredRecipe.usernameSelector,restoredRecipe.passwordSelector],[recipe.launchUrl,recipe.usernameSelector,recipe.passwordSelector]);
 assert.ok(restoredRecipe.username===signIn.username&&restoredRecipe.password===signIn.password);
 const organization=await command('organizations/create',{name:'Isolated employer archive boundary'},201),prefix='/org/'+organization.id;
 assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,200);
 await app.pause();
 const exportRefusal=await cli(['export','--output','exports/isolated-employer.rer'],4);assert.match(exportRefusal,/isolated_organization_export_forbidden/);
 await assert.rejects(lstat(join(app.directory,'exports/isolated-employer.rer')),{code:'ENOENT'});
 const importRefusal=await cli(['import','--input','exports/after-erasure.rer','--yes'],4);assert.match(importRefusal,/isolated_organization_import_forbidden/);
 await app.resume();assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,200,'refused root import preserves the isolated employer');
 await command('erasure/policy',{organizationId:organization.id,confirm:true,automaticDeletion:false,honorLegalHolds:true});
 const resetPreview=await command('erasure/preview',{kind:'organization',target:organization.id});
 const reset=await command('erasure/confirm',{organizationId:organization.id,previewId:resetPreview.id,confirmation:'RESET '+app.origin+prefix});assert.equal(reset.local,'complete');
 assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,404);
 await app.pause();await cli(['export','--output','exports/erased-employer.rer']);
 let erasedManifest;const erasedRows=[];
 for await(const record of fileRecords(join(app.directory,'exports/erased-employer.rer'))){if(record.kind==='manifest')erasedManifest=record;if(record.kind==='part')erasedRows.push(...record.items.filter(item=>item.kind==='row'&&item.table.startsWith('org_'+organization.id+'_')));}
 assert.ok(erasedRows.some(item=>item.table==='org_'+organization.id+'_auth_erasure_receipts'),'anonymous employer accountability remains portable');
 assert.ok(!erasedRows.some(item=>item.table==='org_'+organization.id+'_oa_operators'),'no erased employer directory is restored into an archive');
 assert.ok(!JSON.stringify(erasedRows).includes(app.vars.OWNER_EMAIL),'anonymous employer namespace holds no person email');
 const namespace='org_'+organization.id+'_',secretColumns=new Set(['private_key','encrypted_private','sealed_work','sealed_token','sealed_secret','sealed_secrets','secret_hash','token_hash']);
 for(const table of erasedManifest.tables.filter(table=>table.name.startsWith(namespace))) {
  assert.ok(!['auth_settings','oa_dev_credentials'].includes(table.name.slice(namespace.length)),'installation-local credential store excluded');
  assert.ok(table.columns.every(column=>!secretColumns.has(column.name)),'private credential and sealed-work columns excluded from '+table.name);
 }
 return {beforeEpoch:before.epoch,afterEpoch:after.epoch};
}

export async function requestPortability(t) {
 const {app,runtime,cli}=await archiveInstallation(t);
 const owner=await register(runtime,await app.signIn());
 const command=async(path,data,status=200)=>{
  const response=await app.post('/api/auth/'+path,data,owner.cookie);
  assert.equal(response.status,status,path);
  return response.json();
 };
 const ownerId=(await (await app.get('/api/auth/me',{cookie:owner.cookie})).json()).user.id;
 const manager=await command('directory/onboard',{email:'manager@northwind.example.com',name:'Sam Ellis',kind:'employee'},201);
 const applicant=await command('directory/onboard',{email:'applicant@northwind.example.com',name:'Casey Jordan',kind:'employee',set:{manager:manager.id}},201);
 const managerFactor=await register(runtime,await app.signIn('/app/account','manager@northwind.example.com'));
 const applicantFactor=await register(runtime,await app.signIn('/app/account','applicant@northwind.example.com'));
 const company=await command('company-apps/create',{name:'Archived approval workspace',entityId:'https://archive.example.com',acsUrl:'https://archive.example.com/acs'},201);
 await command('requests/policy',{appId:company.id,deciderId:ownerId,maxDurationMs:60000,requireManager:true});
 const filed=await submitRequest(runtime,applicantFactor,{appId:company.id,purpose:'Review archive records',role:'reader',durationMs:60000});
 assert.equal(filed.status,201);
 const {id:requestId}=await filed.json(),approve={kind:'request',targetId:requestId,operation:'approve',reason:'Read access is required'};
 assert.equal((await decide(runtime,managerFactor,approve)).status,200);

 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 const tables=['auth_request_manager_policies','auth_request_manager_steps'];
 const approvalRows=async archive=>{
  const rows=[];
  for await(const record of fileRecords(join(app.directory,archive)))if(record.kind==='part') {
   rows.push(...record.items.filter(item=>item.kind==='row'&&tables.includes(item.table)));
  }
  return rows.sort((a,b)=>a.table.localeCompare(b.table));
 };
 await app.pause();
 await cli(['export','--output','exports/approvals.rer']);
 const exported=await approvalRows('exports/approvals.rer');
 assert.deepEqual(exported.map(item=>item.table),tables,'both manager approval stores travel');
 // The exported request can still be completed on the original installation.
 const route=async(cookie,id=requestId)=>{
  const response=await app.get('/api/auth/requests',{cookie});assert.equal(response.status,200);
  const row=(await response.json()).requests.find(item=>item.id===id);
  if(id===requestId)assert.deepEqual([row.manager_id,row.manager_approval_name,row.manager_approval_reason],[manager.id,'Sam Ellis',approve.reason]);
  return [row.person_id,row.state,row.next_decider_id,row.approval_stage];
 };
 await app.resume();
 assert.deepEqual(await route(owner.cookie),[applicant.id,'pending',ownerId,'app']);
 assert.equal((await decide(runtime,owner,approve)).status,200);
 await app.pause();
 await cli(['reset','--yes']);
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 await cli(['import','--input','exports/approvals.rer','--yes']);
 await cli(['export','--output','exports/restored-approvals.rer']);
 assert.deepEqual(await approvalRows('exports/restored-approvals.rer'),exported,'every exported manager policy and approval field survives import');

 await app.resume();
 const authenticated=await authenticate(runtime,owner.key);assert.equal(authenticated.response.status,200);
 const proof=await app.post('/auth/identity/email/request',{email:app.vars.OWNER_EMAIL},cookieOf(authenticated.response)),link=await app.link();
 const confirmed=await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')},cookieOf(proof));assert.equal(confirmed.status,200);
 const cookie=cookieOf(confirmed);
 // Import holds both staff accounts and advances the manager's authority version.
 for(const {key} of [managerFactor,applicantFactor]) {
  const {response}=await authenticate(runtime,key);
  assert.equal(response.status,403);assert.equal((await response.json()).error,'account_unavailable');
 }
 const held=[applicant.id,'pending',null,null];
 assert.deepEqual(await route(cookie),held);
 const restoredOwner={key:owner.key,cookie};
 const refuseStale=async()=>{
  for(const operation of ['approve','deny']) {
   const refused=await decide(runtime,restoredOwner,{...approve,operation});
   assert.equal(refused.status,409);assert.equal((await refused.json()).error,'request_state_changed');
  }
  assert.deepEqual(await route(cookie),held,'an archived approval cannot grant access');
 };
 await refuseStale();
 const people=await (await app.get('/api/auth/people',{cookie})).json();
 const admit=async person=>{
  const {email,reinviteVersion}=people.find(p=>p.id===person.id);
  assert.equal((await app.post('/api/auth/people/reinvite',{personId:person.id,email,version:reinviteVersion},cookie)).status,201);
  return register(runtime,await app.signIn('/app/account',email));
 };
 const newManager=await admit(manager),newApplicant=await admit(applicant);
 await refuseStale();
 assert.equal((await app.post('/api/auth/requests/cancel',{id:requestId},newApplicant.cookie)).status,200);
 assert.deepEqual(await route(cookie),[applicant.id,'cancelled',null,null]);
 const fresh=await submitRequest(runtime,newApplicant,{appId:company.id,purpose:'Review current records',role:'reader',durationMs:60000});
 assert.equal(fresh.status,201);
 const {id}=await fresh.json(),decision={...approve,targetId:id};
 assert.deepEqual(await route(cookie,id),[applicant.id,'pending',manager.id,'manager']);
 assert.equal((await decide(runtime,newManager,decision)).status,200);
 assert.deepEqual(await route(cookie,id),[applicant.id,'pending',ownerId,'app']);
 assert.equal((await decide(runtime,restoredOwner,{...decision,operation:'deny',reason:'Access no longer needed'})).status,200);
 assert.deepEqual(await route(cookie,id),[applicant.id,'denied',null,null]);
}

export async function countryPortability(t) {
 const {app,runtime,cli}=await archiveInstallation(t);
 const owner=await register(runtime,await app.signIn());
 const command=async(path,data,status=200)=>{
  const response=await app.post('/api/auth/'+path,data,owner.cookie);
  assert.equal(response.status,status,path);
  return response.json();
 };
 const readFactors=async cookie=>{
  const response=await app.get('/api/auth/factors',{cookie});
  assert.equal(response.status,200);
  return response.json();
 };
 const ownerId=(await (await app.get('/api/auth/me',{cookie:owner.cookie})).json()).user.id;
 await command('factors/country-policy',{mode:'passkey',missing:'allow'});
 assert.equal((await readFactors(owner.cookie)).countryPolicy.mode,'passkey');
 const callback='http://localhost:4199/callback';
 const oidc=await command('oidc-apps/create',{name:'Archive country decisions',authMethod:'client_secret_basic',redirectUris:callback},201);
 await command('company-apps/assign',{appId:oidc.id,principalType:'person',principalId:ownerId,role:'member'});
 const authorized=await app.get('/oidc/authorize?'+new URLSearchParams({client_id:oidc.clientId,redirect_uri:callback,response_type:'code',scope:'openid'}),{cookie:owner.cookie});
 assert.equal(authorized.status,302);
 assert.ok(new URL(authorized.headers.get('location')).searchParams.has('code'));
 const countryActivity=async cookie=>{
  const response=await app.get('/api/auth/audit?event=oidc_country_decision',{cookie});
  assert.equal(response.status,200);
  return (await response.json()).events.find(event=>event.subject_id===oidc.id);
 };
 const countryEvent=await countryActivity(owner.cookie);
 assert.equal(JSON.parse(countryEvent.detail).result,'allow');

 const path='exports/country-decisions.rer';
 await app.pause();
 await cli(['export','--output',path]);
 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 const archived=[];
 for await(const record of fileRecords(join(app.directory,path))) {
  if(record.kind==='manifest') {
   assert.ok(record.excludedTables.includes('auth_oidc_country_history'));
   assert.ok(record.excludedTables.includes('auth_settings'));
  }
  if(record.kind==='part')archived.push(...record.items);
 }
 const decision=archived.find(item=>item.table==='auth_activity'&&item.row.event==='oidc_country_decision'&&item.row.subject_id===oidc.id);
 assert.ok(decision);
 const detail=archived.find(item=>item.table==='auth_activity_details'&&item.row.activity_id===decision.row.id);
 assert.deepEqual(JSON.parse(detail.row.detail),JSON.parse(countryEvent.detail));

 await cli(['reset','--yes']);
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 await cli(['import','--input',path,'--yes']);
 await app.resume();
 const authenticated=await authenticate(runtime,owner.key);
 assert.equal(authenticated.response.status,200);
 const cookie=cookieOf(authenticated.response);
 assert.deepEqual(await countryActivity(cookie),countryEvent);
 assert.equal((await readFactors(cookie)).countryPolicy.mode,'off');
}

export async function passwordPolicyPortability(t) {
 const {app,runtime,cli}=await archiveInstallation(t);
 const owner=await register(runtime,await app.signIn());
 let commandCookie=owner.cookie;
 const command=async(path,data,status=200)=>{const response=await app.post('/api/auth/'+path,data,commandCookie);assert.equal(response.status,status,path+' '+await response.clone().text());return response.json();};
 await command('erasure/policy',{confirm:true,automaticDeletion:false,honorLegalHolds:true});
 const worker=await command('directory/onboard',{email:'worker@northwind.example.com',name:'Morgan Ellis',kind:'contractor',set:{department:'Engineering'}},201);
 const factor=await register(runtime,await app.signIn('/app/account','worker@northwind.example.com'));await register(runtime,factor.cookie);
 const group=await command('groups/create',{name:'Archive password policy'},201);
 await command('groups/add',{groupId:group.id,personId:worker.id});
 const policyConfig=async cookie=>(await (await app.get('/api/auth/factors',{cookie})).json()).passwordPolicies.config;
 const policy=await policyConfig(commandCookie);
 const rule={groupId:group.id,minLength:16,required:['symbol'],lockoutAttempts:3,lockoutMinutes:null};
 const publish=async draft=>{
  const {previewProof}=await command('factors/password/preview',draft);
  return command('factors/password/publish',{...draft,previewProof});
 };
 const first=await publish({...policy,enabled:true,groupPolicies:[rule]});
 const second=await publish({...policy,revision:first.revision,enabled:true,groupPolicies:[rule],
  defaultPolicy:{...policy.defaultPolicy,minLength:14,required:['digit']}});
 const publishedPolicy=await policyConfig(commandCookie);
 assert.equal(publishedPolicy.revision,second.revision);
 const password='example-SyntheticArchive!123';
 const passwordSignIn=()=>app.post('/auth/identity/password',{email:'worker@northwind.example.com',password});
 assert.equal((await app.post('/api/auth/factors/password/set',{password},factor.cookie)).status,200);
 assert.equal((await passwordSignIn()).status,200);
 // Rotation and archive custody use real public doors; only the remote SCIM
 // service is a test edge. Neither the old nor replacement secret is portable.
 const {scimServer}=await import('../auth/scim-server.mjs'),edge=await scimServer(t,'synthetic-auth-20');
 const company=await command('company-apps/create',{name:'Archive credential custody',entityId:'https://archive.example.com',acsUrl:'https://archive.example.com/acs'},201);
 await command('provisioning/connect',{appId:company.id,baseUrl:edge.url+'/scim/v2',token:'synthetic-auth-20'},201);
 await command('provisioning/rotate',{appId:company.id,token:'synthetic-auth-21'});edge.token='synthetic-auth-21';
 const stagedKey=await command('keys/stage',{},201);assert.ok(stagedKey.kid);
 const now=Date.now(),ownerId=(await (await app.get('/api/auth/me',{cookie:commandCookie})).json()).user.id;await command('reviews/create',{name:'Portable quarterly snapshot',reviewerId:ownerId,periodStart:now-86400000,periodEnd:now-1000,dueAt:now+86400000,intervalMonths:3},201);
 for(const path of ['/api/auth/activity','/auth-assets/auth-ui.js','/auth-assets/decisions-ui.js','/auth-assets/retention-ui.js']) {
  const response=await app.get(path,{cookie:commandCookie});assert.equal(response.status,200);const body=await response.text();
  for(const secret of ['synthetic-auth-20','synthetic-auth-21'])assert.ok(!body.includes(secret),'rotation credentials absent from logs and assets');
 }
 await app.pause();await cli(['export','--output','exports/before-erasure.rer']);await app.resume();
 const preview=await command('erasure/preview',{kind:'person',target:worker.id});await command('erasure/confirm',{previewId:preview.id,confirmation:'ERASE',confirmRemoteDeletion:true});
 const revocations=(await (await app.get('/api/auth/activity',{cookie:commandCookie})).json()).find(row=>row.event==='erasure_credentials_revoked');
 assert.ok(revocations);const revocationAudit=JSON.parse(revocations.detail);assert.equal(revocationAudit.counts.passkeys,2);assert.ok(!JSON.stringify(revocations).includes('worker@northwind.example.com'));assert.ok(!JSON.stringify(revocations).includes('Morgan Ellis'));
 assert.equal(revocationAudit.counts.passwords,1);
 assert.equal((await passwordSignIn()).status,403);
 await app.pause();await cli(['export','--output','exports/after-erasure.rer']);
 const {fileRecords}=await import('@runeditrun/rer/modules/portability/files');
 let before,after;
 for await(const record of fileRecords(join(app.directory,'exports/before-erasure.rer')))if(record.kind==='manifest')before=record;
 const archived=[];
 for await(const record of fileRecords(join(app.directory,'exports/after-erasure.rer'))){if(record.kind==='manifest')after=record;if(record.kind==='part')archived.push(...record.items);}
 assert.ok(before.excludedTables.includes('auth_password_credentials'),'archive reports password verifiers and lockouts as excluded');
 assert.ok(before.tables.some(table=>table.name==='auth_password_policy_versions'));
 const policyVersions=items=>items.filter(item=>item.kind==='row'&&item.table==='auth_password_policy_versions').map(item=>item.row).sort((a,b)=>a.sequence-b.sequence);
 assert.deepEqual(policyVersions(archived).map(row=>row.revision),[first.revision,second.revision]);
 for(const secret of ['synthetic-auth-20','synthetic-auth-21'])assert.ok(!JSON.stringify(archived).includes(secret),'rotated credentials absent from the real archive');
 const credentialColumns=new Set(['private_key','encrypted_private','sealed_work','sealed_token','sealed_secret','sealed_secrets','secret_hash','token_hash']);
 for(const table of after.tables)assert.ok(table.columns.every(column=>!credentialColumns.has(column.name)),'private custody columns excluded from every portable store');
 assert.ok(after.tables.some(table=>table.name==='auth_review_schedules'),'review parents travel with their snapshots');
 assert.equal(before.sourceIdentity,after.sourceIdentity);assert.ok(after.epoch>before.epoch);assert.ok(after.journal.length);
 assert.ok(!JSON.stringify(archived).includes('worker@northwind.example.com'),'every exported store omits erased email');
 assert.ok(archived.some(item=>item.table==='auth_activity'&&item.row.event==='erasure_completed'),'anonymous accountability is portable');
 await cli(['reset','--yes']);assert.equal(await lstat(join(app.directory,'.dev.vars')).catch(()=>null),null,'local reset removes private configuration');
 await writeFile(join(app.directory,'.dev.vars'),varsText(app.vars),{mode:0o600});
 const refused=await cli(['import','--input','exports/before-erasure.rer','--journal','exports/after-erasure.rer','--yes'],4);assert.match(refused,/erasure_epoch/);
 await cli(['import','--input','exports/after-erasure.rer','--yes']);await app.resume();
 const authenticated=await authenticate(runtime,owner.key);assert.equal(authenticated.response.status,200);
 const proof=await app.post('/auth/identity/email/request',{email:app.vars.OWNER_EMAIL},cookieOf(authenticated.response)),link=await app.link();
 const confirmed=await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')},cookieOf(proof));assert.equal(confirmed.status,200);
 const people=await (await app.get('/api/auth/people',{cookie:cookieOf(confirmed)})).json();assert.ok(people.some(p=>p.email==='owner@example.com'));assert.ok(!people.some(p=>p.email==='worker@northwind.example.com'));
 const restoredAudit=(await (await app.get('/api/auth/activity',{cookie:cookieOf(confirmed)})).json()).find(row=>row.event==='erasure_credentials_revoked'&&row.subject_id===revocationAudit.id);assert.deepEqual(JSON.parse(restoredAudit.detail),revocationAudit,'the product archive restore preserves the same opaque id and kind counts');
 assert.notEqual((await authenticate(runtime,factor.key)).response.status,200,'the erased passkey stays refused after the product archive restore');
 // Hosting an isolated employer grants no authority to export its directory or
 // to restore over it. Keep the original identity/journal restore proof above.
 commandCookie=cookieOf(confirmed);
 assert.deepEqual(await policyConfig(commandCookie),publishedPolicy);
 await app.pause();await cli(['export','--output','exports/restored.rer']);await app.resume();
 const restored=[];
 for await(const record of fileRecords(join(app.directory,'exports/restored.rer')))if(record.kind==='part')restored.push(...record.items);
 assert.deepEqual(policyVersions(restored),policyVersions(archived),'every field of each policy version survives import');
 const organization=await command('organizations/create',{name:'Isolated employer archive boundary'},201),prefix='/org/'+organization.id;
 assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,200);
 await app.pause();
 const exportRefusal=await cli(['export','--output','exports/isolated-employer.rer'],4);assert.match(exportRefusal,/isolated_organization_export_forbidden/);
 await assert.rejects(lstat(join(app.directory,'exports/isolated-employer.rer')),{code:'ENOENT'});
 const importRefusal=await cli(['import','--input','exports/after-erasure.rer','--yes'],4);assert.match(importRefusal,/isolated_organization_import_forbidden/);
 await app.resume();assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,200,'refused root import preserves the isolated employer');
 await command('erasure/policy',{organizationId:organization.id,confirm:true,automaticDeletion:false,honorLegalHolds:true});
 const resetPreview=await command('erasure/preview',{kind:'organization',target:organization.id});
 const reset=await command('erasure/confirm',{organizationId:organization.id,previewId:resetPreview.id,confirmation:'RESET '+app.origin+prefix});assert.equal(reset.local,'complete');
 assert.equal((await app.get(prefix+'/.well-known/openid-configuration')).status,404);
 await app.pause();await cli(['export','--output','exports/erased-employer.rer']);
 let erasedManifest;const erasedRows=[];
 for await(const record of fileRecords(join(app.directory,'exports/erased-employer.rer'))){if(record.kind==='manifest')erasedManifest=record;if(record.kind==='part')erasedRows.push(...record.items.filter(item=>item.kind==='row'&&item.table.startsWith('org_'+organization.id+'_')));}
 assert.ok(erasedRows.some(item=>item.table==='org_'+organization.id+'_auth_erasure_receipts'),'anonymous employer accountability remains portable');
 assert.ok(!erasedRows.some(item=>item.table==='org_'+organization.id+'_oa_operators'),'no erased employer directory is restored into an archive');
 assert.ok(!JSON.stringify(erasedRows).includes(app.vars.OWNER_EMAIL),'anonymous employer namespace holds no person email');
 const namespace='org_'+organization.id+'_',secretColumns=new Set(['private_key','encrypted_private','sealed_work','sealed_token','sealed_secret','sealed_secrets','secret_hash','token_hash']);
 assert.ok(!erasedManifest.tables.some(table=>table.name===namespace+'auth_password_policy_versions'),'no isolated employer password policies travel in an installation archive');
 for(const table of erasedManifest.tables.filter(table=>table.name.startsWith(namespace))) {
  assert.ok(!['auth_settings','oa_dev_credentials'].includes(table.name.slice(namespace.length)),'installation-local credential store excluded');
  assert.ok(table.columns.every(column=>!secretColumns.has(column.name)),'private credential and sealed-work columns excluded from '+table.name);
 }
 return {beforeEpoch:before.epoch,afterEpoch:after.epoch};
}
