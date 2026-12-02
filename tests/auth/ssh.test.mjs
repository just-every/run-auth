import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFile,spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {createServer} from 'node:net';
import {homedir,userInfo} from 'node:os';
import {join} from 'node:path';
import {openRuntime,emailSession} from './runtime.mjs';
import {authenticate,register} from './webauthn.mjs';
import {passkeyPerson,post,signInAgain} from './agents-helpers.mjs';

function invoke(command,args,input) {
 const result=spawnSync(command,args,{input,encoding:'utf8',timeout:10000});
 if(result.error)throw result.error;
 return result;
}

function keygen(args,input) {
 const result=invoke('ssh-keygen',args,input);
 assert.equal(result.status,0,result.stderr);
 return result.stdout;
}

async function localSshd(t,dir,caKey,principal) {
 const socket=createServer().listen(0,'127.0.0.1');
 await once(socket,'listening');
 const port=socket.address().port;
 await new Promise((resolve,reject)=>socket.close(error=>error?reject(error):resolve()));
 const host=join(dir,'host'), ca=join(dir,'ca.pub'), principals=join(dir,'principals'), known=join(dir,'known_hosts'), config=join(dir,'sshd_config');
 keygen(['-q','-t','ed25519','-N','','-f',host]);
 await writeFile(ca,caKey+'\n');
 await writeFile(principals,principal+'\n');
 await writeFile(known,`[127.0.0.1]:${port} ${await readFile(host+'.pub','utf8')}`);
 // Linux CI users may have locked passwords. PAM's account check permits a
 // valid public-key login for those users while both password doors stay off.
 await writeFile(config,`Port ${port}\nListenAddress 127.0.0.1\nHostKey ${host}\nPidFile ${join(dir,'sshd.pid')}\nAuthorizedKeysFile none\nTrustedUserCAKeys ${ca}\nAuthorizedPrincipalsFile ${principals}\nAuthenticationMethods publickey\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nPermitRootLogin prohibit-password\nPrintMotd no\nLogLevel VERBOSE\n`);
 const sshd=spawn(process.env.AUTH_SSHD??'/usr/sbin/sshd',['-D','-e','-f',config],{stdio:['ignore','ignore','pipe']});
 const stopped=once(sshd,'close');let log='';
 t.after(async()=>{sshd.kill();await stopped;});
 await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(new Error(`sshd did not listen: ${log}`)),5000);
  sshd.once('error',error=>{clearTimeout(timer);reject(error);});
  stopped.then(([code])=>{clearTimeout(timer);reject(new Error(`sshd exited ${code}: ${log}`));},reject);
  sshd.stderr.on('data',chunk=>{log+=chunk;if(log.includes('Server listening on')){clearTimeout(timer);resolve();}});
 });
 return {log:()=>log,async connect(key,certificate){
  const file=join(dir,'certificate.pub');await writeFile(file,certificate);
  // Disable the developer's SSH configuration and agent. The local server
  // accepts only certificates signed by Auth and holding the pinned principal.
  const args=['-F','/dev/null','-p',String(port),'-i',key,'-o',`CertificateFile=${file}`,'-o',`UserKnownHostsFile=${known}`,
   '-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','ConnectTimeout=4',
   `${userInfo().username}@127.0.0.1`,'printf auth-ssh-connected'];
  return new Promise(resolve=>execFile('ssh',args,{timeout:10000},(error,stdout,stderr)=>resolve({status:error?.code??0,stdout,stderr})));
 }};
}

async function command(r,path,body,cookie,status=200) {
 const response=await r.call('/api/auth/'+path,post(body,cookie));
 const result=await response.json();
 assert.equal(response.status,status,`${path}: ${result.error??'unexpected status'}`);
 if(!response.ok)assert.equal(result.certificate,undefined);
 return result;
}

function sign(key,proof,message=proof.message) {
 return {transaction:proof.transaction,signature:keygen(['-Y','sign','-f',key,'-n','auth-ssh'],message)};
}

test("SSH certificates require current group membership and stay scoped to the employer CA",async t=>{
 t.diagnostic("assigned passkey engineers get ten-minute OpenSSH certificates that sshd accepts until expiry");
 await checkSshCertificates(t);
 t.diagnostic("SSH server groups and CAs stay scoped to the selected organization");
 await isolateSshCas(t);
});

async function checkSshCertificates(t) {
 // Keep OpenSSH StrictModes enabled for the principals file. A shared
 // temporary directory is writable by other users even with the sticky bit.
 const dir=await mkdtemp(join(homedir(),'.auth-ssh-'));
 const r=await openRuntime();
 t.after(async()=>{await r.close();await rm(dir,{recursive:true,force:true});});
 const key=join(dir,'user'), wrongKey=join(dir,'different');
 for(const path of [key,wrongKey])keygen(['-q','-t','ed25519','-N','','-f',path]);
 const publicKey=(await readFile(key+'.pub','utf8')).trim();
 const realNow=Math.floor(Date.now()/1000)*1000;
 r.now=realNow-601000;
 const owner=await passkeyPerson(r,'ssh-owner','owner@example.com','owner');
 const engineer=await passkeyPerson(r,'ssh-engineer','engineer@example.com');
 const unassigned=await passkeyPerson(r,'ssh-unassigned','unassigned@example.com');
 const {id:groupId}=await command(r,'groups/create',{name:'Engineers'},owner.cookie,201);
 await command(r,'groups/add',{groupId,personId:'ssh-engineer'},owner.cookie);
 const {id:targetId}=await command(r,'ssh/create',{name:'Production Linux',groupId},owner.cookie,201);
 const {id:otherTarget}=await command(r,'ssh/create',{name:'Staging Linux',groupId},owner.cookie,201);
 const options={targetId,publicKey};
 const begin=(cookie=engineer.cookie,data=options,status=200)=>command(r,'ssh/options',data,cookie,status);
 const issue=(proof,status=201,cookie=engineer.cookie)=>command(r,'ssh/issue',proof,cookie,status);

 assert.equal((await begin(unassigned.cookie,options,403)).error,'ssh_access_denied');
 assert.equal((await begin(await emailSession(r,'engineer@example.com'),options,403)).error,'ssh_passkey_required');
 assert.equal((await begin(engineer.cookie,{...options,publicKey:'ssh-ed25519 invalid'},400)).error,'invalid_ssh_public_key');
 const foreign=await r.call('/api/auth/ssh/options',{...post(options,engineer.cookie),headers:{origin:'https://other.example.com'}});
 assert.equal(foreign.status,403);
 const withoutProof=await authenticate(r,owner.key);
 assert.equal((await command(r,'ssh/create',{name:'Unapproved Linux',groupId},withoutProof.response.headers.get('set-cookie')?.split(';')[0],403)).error,'local_email_step_up_required');
 const proof=await begin();
 await issue(sign(key,proof),400,unassigned.cookie);
 assert.equal((await issue(sign(wrongKey,proof),403)).error,'invalid_ssh_key_proof');
 const oldProof=await begin(), old=await issue(sign(key,oldProof));
 assert.equal(old.expiresAt-r.now,600000);
 assert.equal((await issue(sign(key,oldProof),400)).error,'invalid_challenge');

 r.now=realNow;
 const valid=await issue(sign(key,await begin()));
 const staging=await issue(sign(key,await begin(engineer.cookie,{...options,targetId:otherTarget})));
 const model=await (await r.call('/api/auth/ssh',{cookie:owner.cookie})).json();
 assert.deepEqual(model.managed[0].people,[{email:'engineer@example.com',principal:valid.principal}]);
 assert.notEqual(staging.principal,valid.principal);
 const employeeModel=await (await r.call('/api/auth/ssh',{cookie:engineer.cookie})).json();
 assert.equal(employeeModel.assigned.length,2);
 assert.equal(employeeModel.caPublicKey,undefined);
 const server=await localSshd(t,dir,model.caPublicKey,valid.principal);
 const success=await server.connect(key,valid.certificate);
 const reason=server.log().match(/bad ownership or modes|account is locked|PAM: [^\n]+|Certificate invalid: expired|Certificate does not contain an authorized principal/gi);
 assert.equal(success.status,0,[success.stderr,...reason??[]].join('\n'));
 assert.equal(success.stdout,'auth-ssh-connected');
 const expired=await server.connect(key,old.certificate);
 assert.equal(expired.status,255);
 assert.match(expired.stderr,/Permission denied/);
 assert.ok(/Certificate invalid: expired/i.test(server.log()),'sshd reports that the certificate expired');
 assert.match((await server.connect(key,staging.certificate)).stderr,/Permission denied/);
 assert.match((await server.connect(wrongKey,valid.certificate)).stderr,/Permission denied/);

 const admin=await signInAgain(r,owner,'owner@example.com');
 const raced=await begin();
 const blocked=await r.call('/api/auth/ssh/issue',{...post(sign(key,raced),engineer.cookie),factorRace:`DELETE FROM auth_group_members WHERE group_id='${groupId}' AND person_id='ssh-engineer'`});
 assert.equal(blocked.status,409,'a membership removed at commit blocks the certificate and receipt');
 assert.equal((await blocked.json()).certificate,undefined);
 await begin(engineer.cookie,options,403);
 await command(r,'groups/add',{groupId,personId:'ssh-engineer'},admin.cookie);
 const pending=await begin();
 await command(r,'people/suspend',{personId:'ssh-engineer'},admin.cookie);
 await issue(sign(key,pending),401);
 await begin(engineer.cookie,options,401);
 const history=await r.call('/api/auth/audit?event=ssh.certificate_issued',{cookie:admin.cookie});
 assert.equal(history.status,200);
 const {events}=await history.json();
 assert.equal(events.length,3);
 const receipt=events.find(event=>JSON.parse(event.detail).serial===valid.serial);
 assert.equal(receipt.actor_id,'ssh-engineer');
 assert.equal(receipt.subject_id,'ssh-engineer');
 assert.deepEqual(JSON.parse(receipt.detail),{target:'Production Linux',groupId,principal:valid.principal,serial:valid.serial,
  fingerprint:keygen(['-lf',key+'.pub']).split(' ')[1],expiresAt:valid.expiresAt});
 assert.ok(!JSON.stringify(events).includes(valid.certificate.trim()));
 await command(r,'ssh/remove',{targetId:otherTarget},admin.cookie);
 await command(r,'groups/delete',{id:groupId},admin.cookie);
 assert.deepEqual((await (await r.call('/api/auth/ssh',{cookie:admin.cookie})).json()).managed,[]);
}

async function isolateSshCas(t) {
 const r=await openRuntime();t.after(()=>r.close());
 const owner=await passkeyPerson(r,'ssh-owner','owner@example.com','owner');
 const {id:orgId}=await command(r,'organizations/create',{name:'SSH tenant'},owner.cookie,201);
 const other={origin:r.origin,call:(path,options)=>r.call('/org/'+orgId+path,options),mails:()=>r.mails()};
 const tenantOwner=await register(other,await emailSession(other,'owner@example.com'));
 const makeTarget=async(runtime,cookie)=>{
  const {id:groupId}=await command(runtime,'groups/create',{name:'Engineers'},cookie,201);
  const person=(await (await runtime.call('/api/auth/me',{cookie})).json()).user;
  await command(runtime,'groups/add',{groupId,personId:person.id},cookie);
  return (await command(runtime,'ssh/create',{name:'Production Linux',groupId},cookie,201)).id;
 };
 const rootTarget=await makeTarget(r,owner.cookie), otherTarget=await makeTarget(other,tenantOwner.cookie);
 const root=await (await r.call('/api/auth/ssh',{cookie:owner.cookie})).json();
 const tenant=await (await other.call('/api/auth/ssh',{cookie:tenantOwner.cookie})).json();
 assert.deepEqual(root.assigned.map(row=>row.id),[rootTarget]);
 assert.deepEqual(tenant.assigned.map(row=>row.id),[otherTarget]);
 assert.ok(root.caPublicKey&&tenant.caPublicKey&&root.caPublicKey!==tenant.caPublicKey);
 await command(other,'ssh/options',{targetId:rootTarget},tenantOwner.cookie,403);
 await command(other,'ssh/remove',{targetId:rootTarget},tenantOwner.cookie,404);
 await command(other,'ssh/options',{targetId:otherTarget},owner.cookie,401);
}
