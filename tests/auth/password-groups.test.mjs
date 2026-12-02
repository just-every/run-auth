import {test} from 'node:test';
import assert from 'node:assert/strict';
import {pbkdf2Sync} from 'node:crypto';
import {cookieOf,emailSession,openRuntime} from './runtime.mjs';
import {authenticate,register} from './webauthn.mjs';
import {finishProof,requestProof} from './policy-helpers.mjs';

const owner='owner@example.com',member='member@example.com',password='synthetic-auth-password-example';
const configure='/api/auth/factors/password/group',set='/api/auth/factors/password/set',signIn='/auth/identity/password';
const post=(data,cookie,extra)=>({method:'POST',data,cookie,...extra});
const newPassword=(value=password)=>({password:value,confirmation:value});
const login=(r,email=member,value=password,extra)=>r.call(signIn,post({email,password:value,returnTo:'/app'},undefined,extra));
const memberCredential=r=>r.db.prepare("SELECT * FROM auth_password_credentials WHERE person_id='pw-member'").first();

async function read(response,status=200) {
 assert.equal(response.status,status,await response.clone().text());
 return response.json();
}
async function fixture(t) {
 const r=await openRuntime();t.after(()=>r.close());
 await r.person('pw-owner',owner,'owner');await r.person('pw-member',member);
 const admin=await register(r,await emailSession(r,owner)),emailOnly=await emailSession(r,member),employee=await register(r,emailOnly);
 const command=(path,data,extra)=>r.call('/api/auth/'+path,post(data,admin.cookie,extra));
 const group=await read(await command('groups/create',{name:'Password pilot'}),201);
 for(const address of [owner,member])await read(await command('groups/add',{groupId:group.id,email:address}));
 return {r,admin,employee,emailOnly,command,groupId:group.id};
}

test("Group password opt-in enforces enrollment authority, session revocation and durable password lockout",async t=>{
 t.diagnostic("password enrollment uses current employer group membership and committing passkey and email authority");
 await checkPasswordGroupEligibility(t);
 t.diagnostic("password failures accumulate atomically, survive restart, and only lock the password");
 await checkPasswordLockout(t);
});

async function checkPasswordGroupEligibility(t) {
 const {r,admin,employee,emailOnly,groupId}=await fixture(t);
 const enable={groupId,enabled:true};
 assert.equal((await r.call(set,post(newPassword(),employee.cookie))).status,403,'opt-in is off on a fresh group');
 assert.equal((await r.call(configure,post(enable))).status,401);
 assert.equal((await r.call(configure,post(enable,employee.cookie))).status,403);
 const raced=await r.call(configure,post(enable,admin.cookie,{factorRace:"UPDATE auth_sessions SET local_email_verified_at=0 WHERE person_id='pw-owner'"}));
 assert.equal(raced.status,403,'a concurrent loss of local email proof refuses the policy write');
 assert.equal((await r.call(set,post(newPassword(),employee.cookie))).status,403);
 const ownerPasskey=await authenticate(r,admin.key);
 assert.equal(ownerPasskey.response.status,200);
 const ownerProof=await finishProof(r,await requestProof(r,owner,cookieOf(ownerPasskey.response)));
 assert.equal(ownerProof.status,200);
 const freshAdmin=cookieOf(ownerProof);
 await read(await r.call(configure,post(enable,freshAdmin)));
 assert.equal((await r.call(set,post(newPassword(),emailOnly))).status,403,'email alone cannot set a password');
 assert.equal((await r.call(set,post(newPassword('short'),employee.cookie))).status,400);
 assert.equal((await r.call(set,post({password,confirmation:'different'},employee.cookie))).status,400);
 const crossOrigin=await login(r,member,password,{headers:{origin:'https://elsewhere.example.com'}});
 assert.equal(crossOrigin.status,403);
 assert.equal((await read(crossOrigin,403)).error,'origin_required');

 const lostMembership=await r.call(set,post(newPassword(),employee.cookie,{factorRace:"DELETE FROM auth_group_members WHERE person_id='pw-member'"}));
 assert.equal(lostMembership.status,403,'eligibility is checked in the credential write');
 assert.equal(await memberCredential(r),null);
 await read(await r.call('/api/auth/groups/add',post({groupId,email:member},freshAdmin)));
 await read(await r.call(set,post(newPassword(),employee.cookie)));
 await read(await r.call(set,post(newPassword(),freshAdmin)));
 const first=await memberCredential(r),second=await r.db.prepare("SELECT * FROM auth_password_credentials WHERE person_id='pw-owner'").first();
 assert.notEqual(first.salt,second.salt);
 assert.equal(first.verifier===second.verifier,false);
 assert.equal(pbkdf2Sync(password,Buffer.from(first.salt,'base64url'),600000,32,'sha256').toString('base64url')===first.verifier,true);

 const passwordSession=cookieOf(await login(r));
 const model=await read(await r.call('/api/auth/me',{cookie:passwordSession}));
 assert.deepEqual(model.user.amr,['pwd']);
 assert.equal(model.password.canSet,false);
 assert.equal(JSON.stringify(model).includes(first.verifier),false);
 assert.equal((await r.call(set,post(newPassword(),passwordSession))).status,403);
 const ownerPassword=cookieOf(await login(r,owner));
 assert.equal((await r.call('/api/auth/people',{cookie:ownerPassword})).status,403);
 assert.equal((await r.call(configure,post({...enable,enabled:false},ownerPassword))).status,403);
 assert.equal((await r.call('/auth/passkeys/register/options',post({},ownerPassword))).status,403);

 // A different employer has its own scope even when the same email is present.
 const org=await read(await r.call('/api/auth/organizations/create',post({name:'Separate employer'},freshAdmin)),201);
 const prefix='/org/'+org.id,scoped={origin:r.origin,mails:()=>r.mails(),call:(path,options)=>r.call(prefix+path,options)};
 const rootCookie=await r.call(prefix+configure,post(enable,freshAdmin));
 assert.equal(rootCookie.status,401);
 const scopedOwner=await register(scoped,await emailSession(scoped,owner));
 const scopedGroup=await read(await scoped.call('/api/auth/groups/create',post({name:'Password pilot'},scopedOwner.cookie)),201);
 await read(await scoped.call('/api/auth/groups/add',post({groupId:scopedGroup.id,email:owner},scopedOwner.cookie)));
 await read(await scoped.call(configure,post({groupId:scopedGroup.id,enabled:true},scopedOwner.cookie)));
 const otherPassword='synthetic-second-employer-password';
 await read(await scoped.call(set,post(newPassword(otherPassword),scopedOwner.cookie)));
 assert.deepEqual(await read(await login(scoped,owner),403),{error:'password_signin_refused'});
 assert.deepEqual(await read(await login(r,owner,otherPassword),403),{error:'password_signin_refused'});
 const scopedPasswordSession=cookieOf(await login(scoped,owner,otherPassword));
 assert.equal((await scoped.call('/api/auth/me',{cookie:scopedPasswordSession})).status,200);
 assert.equal((await r.call('/api/auth/me',{cookie:scopedPasswordSession})).status,401);

 const secondGroup=await read(await r.call('/api/auth/groups/create',post({name:'Second pilot'},freshAdmin)),201);
 await read(await r.call('/api/auth/groups/add',post({groupId:secondGroup.id,email:member},freshAdmin)));
 await read(await r.call(configure,post({groupId:secondGroup.id,enabled:true},freshAdmin)));
 await read(await r.call(configure,post({...enable,enabled:false},freshAdmin)));
 assert.equal((await r.call('/api/auth/me',{cookie:passwordSession})).status,200,'a second enabled membership preserves the session');
 assert.equal((await r.call('/api/auth/me',{cookie:ownerPassword})).status,401,'disabling the last enabled group ends its password sessions');
 assert.equal((await scoped.call('/api/auth/me',{cookie:scopedPasswordSession})).status,200,'root changes do not end another employer’s session');
 await read(await r.call('/api/auth/groups/delete',post({id:secondGroup.id},freshAdmin)));
 assert.equal((await r.call('/api/auth/me',{cookie:passwordSession})).status,401,'deleting the last enabled group ends its password sessions');
 assert.deepEqual(await read(await login(r),403),await read(await login(r,'unknown@example.com'),403));
 await read(await r.call(configure,post(enable,freshAdmin)));
 assert.equal((await r.call('/api/auth/me',{cookie:passwordSession})).status,401,'renewed eligibility does not revive revoked sessions');
 const renewed=cookieOf(await login(r));
 await read(await r.call('/api/auth/groups/remove',post({groupId,personId:'pw-member'},freshAdmin)));
 assert.equal((await login(r)).status,403);
 assert.equal((await r.call('/api/auth/me',{cookie:renewed})).status,401,'removal from the last enabled group ends its password sessions');
 assert.equal((await r.call('/api/auth/me',{cookie:employee.cookie})).status,200,'passkey sessions remain active');
 await read(await r.call('/api/auth/groups/delete',post({id:groupId},freshAdmin)));
 assert.equal((await r.db.prepare('SELECT COUNT(*) AS n FROM auth_password_groups').first()).n,0);
}

async function checkPasswordLockout(t) {
 const {r,employee,command,groupId}=await fixture(t);
 await read(await command('factors/password/group',{groupId,enabled:true}));
 await read(await r.call(set,post(newPassword(),employee.cookie)));
 const first=await login(r);
 assert.equal(first.status,200);
 const refused=await read(await login(r,'unknown@example.com'),403);
 const failures=await Promise.all(Array.from({length:10},()=>login(r,member,'incorrect')));
 for(const result of failures)assert.deepEqual(await read(result,403),refused);
 const locked=await memberCredential(r);
 assert.equal(locked.failed_attempts,10);assert.equal(locked.locked_until,r.now+15*60000);
 await r.restart();
 r.now+=14*60000;
 assert.deepEqual(await read(await login(r),403),refused);
 assert.equal((await memberCredential(r)).locked_until,locked.locked_until);
 const passkey=await authenticate(r,employee.key);
 assert.equal(passkey.response.status,200);
 const passkeyModel=await read(await r.call('/api/auth/me',{cookie:cookieOf(passkey.response)}));
 assert.equal(passkeyModel.password.lockedUntil,locked.locked_until);
 r.now+=60000;
 const resumed=await login(r);
 assert.equal(resumed.status,200);
 assert.equal((await memberCredential(r)).failed_attempts,0);
 assert.equal((await memberCredential(r)).locked_until,0);

 // A password change requires a renewed email confirmation. Password sessions
 // end, while the passkey session doing the change remains usable.
 const replacement='synthetic-auth-replacement-example';
 assert.equal((await r.call(set,post(newPassword(replacement),employee.cookie))).status,403);
 const proof=await finishProof(r,await requestProof(r,member,cookieOf(passkey.response)));
 assert.equal(proof.status,200);
 const confirmed=cookieOf(proof);
 await read(await r.call(set,post(newPassword(replacement),confirmed)));
 for(const response of [first,resumed])assert.equal((await r.call('/api/auth/me',{cookie:cookieOf(response)})).status,401);
 assert.equal((await r.call('/api/auth/me',{cookie:confirmed})).status,200);
 assert.equal((await login(r)).status,403);
 assert.equal((await login(r,member,replacement)).status,200);
}
