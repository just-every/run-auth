import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ownerInstall,passkeyPerson,post,activity,signInAgain} from './agents-helpers.mjs';
import {authenticate,register} from './webauthn.mjs';
import {cookieOf,emailSession} from './runtime.mjs';

const prefix='/api/auth/factors/password';
const address='worker@example.com';
const rule=(minLength,required=[],lockoutAttempts=10)=>({minLength,required,lockoutAttempts,lockoutMinutes:1});
async function checked(response,status) {
 assert.equal(response.status,status);
 return response.json();
}

test('published group order and live memberships determine password changes and password-only lockouts',async t=>{
 const {r,owner}=await ownerInstall(t);
 const worker=await passkeyPerson(r,'worker',address);
 await r.person('other','other@example.com');
 const factors=cookie=>r.call('/api/auth/factors',{cookie});
 const action=(kind,data,cookie=owner.cookie)=>r.call(prefix+'/'+kind,post(data,cookie));
 const group=async name=>(await checked(await r.call('/api/auth/groups/create',post({name},owner.cookie)),201)).id;
 const membership=(action,groupId)=>r.call('/api/auth/groups/'+action,post({groupId,personId:'worker'},owner.cookie));
 const set=(password,cookie=worker.cookie,extra={})=>r.call(prefix+'/set',{...post({password},cookie),...extra});
 const signIn=(password,email=address)=>r.call('/auth/identity/password',post({email,password,returnTo:'/app/apps'}));
 const review=async()=> (await checked(await factors(owner.cookie),200)).passwordPolicies;
 const A=await group('Support'),B=await group('Finance');
 await checked(await membership('add',A),200);
 await checked(await membership('add',B),200);
 const initial=await review();
 assert.equal(initial.config.enabled,false);
 assert.equal((await checked(await set('SyntheticOnly!123'),403)).error,'password_unavailable');

 const draft={...initial.config,enabled:true,defaultPolicy:rule(12),groupPolicies:[
  {groupId:A,...rule(12,[],5)},{groupId:B,...rule(16,['symbol'],2)},
 ]};
 assert.equal((await checked(await action('preview',draft,worker.cookie),403)).error,'passkey_admin_required');
 assert.equal((await checked(await action('preview',{...draft,groupPolicies:[{groupId:'foreign',...rule(12)}]}),400)).error,'invalid_password_group');
 const preview=await checked(await action('preview',draft),200);
 assert.deepEqual(preview.people.map(({id,groupId})=>[id,groupId]),[['other',null],['worker',A]]);
 assert.deepEqual(preview.groups,[[A,'Support'],[B,'Finance']]);
 assert.equal((await review()).config.enabled,false,'preview is read-only');
 assert.equal((await checked(await action('publish',draft),409)).error,'password_preview_required');
 assert.equal((await checked(await action('publish',{...draft,defaultPolicy:rule(13),previewProof:preview.previewProof}),409)).error,'password_preview_required');
 assert.equal((await checked(await r.call(prefix+'/publish',{...post({...draft,previewProof:preview.previewProof},owner.cookie),factorRace:"DELETE FROM auth_group_members WHERE person_id='worker'"}),409)).error,'password_preview_required');
 assert.equal((await review()).config.enabled,false);
 await checked(await membership('add',A),200);
 await checked(await membership('add',B),200);
 const reviewedDraft={...draft,previewProof:preview.previewProof};
 const publish=async config=>{
  const {previewProof}=await checked(await action('preview',config),200);
  return checked(await action('publish',{...config,previewProof}),200);
 };
 const ownerEmail=await emailSession(r,'owner@example.com');
 assert.equal((await checked(await action('publish',reviewedDraft,ownerEmail),403)).error,'passkey_admin_required');
 assert.equal((await checked(await r.call(prefix+'/publish',{...post(draft,owner.cookie),headers:{origin:'https://foreign.example'}}),403)).error,'origin_required');
 const raced=await r.call(prefix+'/publish',{...post(reviewedDraft,owner.cookie),factorRace:"UPDATE auth_sessions SET local_email_verified_at=0 WHERE person_id='owner' AND amr LIKE '%hwk%'"});
 assert.equal((await checked(raced,403)).error,'session_authority_changed');
 assert.equal((await review()).config.enabled,false);
 owner.cookie=(await signInAgain(r,owner,'owner@example.com')).cookie;
 assert.equal((await checked(await action('publish',reviewedDraft),409)).error,'password_preview_required','previews belong to the reviewing session');
 const published=await publish(draft);
 const {id:otherEmployer}=await checked(await r.call('/api/auth/organizations/create',post({name:'Separate company'},owner.cookie)),201);
 const outside='/org/'+otherEmployer;
 assert.equal((await checked(await action('publish',draft),409)).error,'password_policy_changed');
 assert.equal((await activity(r,'password_policy_published'))[0].subject_id,published.revision);
 assert.equal((await checked(await factors(worker.cookie),200)).passwordPolicies,undefined);

 assert.equal((await checked(await set('too-short'),400)).error,'weak_password');
 const oldPassword='example-SyntheticOnly123';
 await checked(await set(oldPassword),200);
 let login=await signIn(oldPassword);
 assert.equal((await checked(login,200)).returnTo,'/app/apps');
 const oldSession=cookieOf(login);
 assert.equal((await r.call(outside+'/api/auth/factors',{cookie:owner.cookie})).status,401);
 assert.equal((await r.call(outside+'/auth/identity/password',post({email:address,password:oldPassword}))).status,403);
 const isolated={origin:r.origin,mails:()=>r.mails(),call:(path,request)=>r.call(outside+path,request)};
 const isolatedOwner=await register(isolated,await emailSession(isolated,'owner@example.com'));
 const isolatedConfig=(await checked(await isolated.call('/api/auth/factors',{cookie:isolatedOwner.cookie}),200)).passwordPolicies.config;
 assert.equal(isolatedConfig.enabled,false);
 const isolatedDraft={...isolatedConfig,enabled:true,defaultPolicy:rule(18,['symbol'])};
 await checked(await isolated.call('/api/auth/organizations/invite',post({email:address,name:'Other employer worker'},isolatedOwner.cookie)),201);
 const isolatedWorker=await register(isolated,await emailSession(isolated,address));
 const isolatedAction=(kind,data)=>isolated.call(prefix+'/'+kind,post(data,isolatedOwner.cookie));
 assert.equal((await checked(await isolatedAction('preview',{...isolatedDraft,groupPolicies:draft.groupPolicies}),400)).error,'invalid_password_group');
 const isolatedPreview=await checked(await isolatedAction('preview',isolatedDraft),200);
 assert.deepEqual(isolatedPreview.people.map(person=>person.email),[address]);
 await checked(await isolatedAction('publish',{...isolatedDraft,previewProof:isolatedPreview.previewProof}),200);
 const isolatedPassword='example-SeparateCompany!789';
 await checked(await isolated.call(prefix+'/set',post({password:isolatedPassword},isolatedWorker.cookie)),200);
 const isolatedLogin=password=>isolated.call('/auth/identity/password',post({email:address,password}));
 await checked(await isolatedLogin(isolatedPassword),200);
 await checked(await isolatedLogin(oldPassword),403);
 await checked(await signIn(isolatedPassword),403);
 await checked(await signIn(oldPassword),200);
 const me=await checked(await r.call('/api/auth/me',{cookie:oldSession}),200);
 assert.deepEqual(me.user.amr,['pwd']);
 assert.equal(me.isAdmin,false);
 assert.equal((await checked(await set('SyntheticOnly234!',oldSession),403)).error,'passkey_required');
 await r.db.batch([
  r.db.prepare("INSERT INTO auth_domain_challenges VALUES('test-domain','example.com','synthetic',?,'owner',?,?)").bind(r.now+60000,r.now,r.now),
  r.db.prepare("INSERT INTO auth_domain_claims(domain,organization_id,challenge_id,verified_at) VALUES('example.com','root','test-domain',?)").bind(r.now),
 ]);
 const domainRace=await r.call('/auth/identity/password',{...post({email:address,password:oldPassword}),
  factorRace:"UPDATE auth_domain_claims SET revoked_at=1 WHERE domain='example.com'"});
 assert.equal((await checked(domainRace,403)).error,'invalid_password_sign_in','password sessions still need domain permission at commit');
 await r.db.prepare("UPDATE auth_domain_claims SET revoked_at=NULL WHERE domain='example.com'").run();

 await checked(await membership('remove',A),200);
 assert.equal((await review()).people.find(p=>p.id==='worker').groupId,B);
 assert.equal((await checked(await set('LongerSynthetic123'),400)).error,'weak_password');
 assert.equal((await checked(await set('ShorterOnly!'),400)).error,'weak_password');
 const newPassword='example-LongerSynthetic123!';
 // A change evaluated against a concurrently removed winning group cannot commit.
 const changed=await set(newPassword,worker.cookie,{factorRace:"DELETE FROM auth_group_members WHERE person_id='worker'"});
 assert.equal((await checked(changed,409)).error,'password_state_changed');
 await checked(await membership('add',B),200);
 await checked(await set(newPassword),200);
 assert.equal((await r.call('/api/auth/me',{cookie:oldSession})).status,401,'password change ends prior password sessions');
 assert.equal((await signIn(oldPassword)).status,403);
 assert.equal((await signIn(newPassword)).status,200,'a correct password resets the preceding failure');
 const unknown=await checked(await signIn('BadSynthetic','unknown@example.com'),403);
 const failed=await Promise.all([signIn('BadSynthetic'),signIn('BadSynthetic2')]);
 for(const result of failed)assert.deepEqual(await checked(result,403),unknown);
 assert.deepEqual(await checked(await signIn(newPassword),403),unknown,'lockout denies the correct password with a uniform reply');
 assert.equal((await activity(r,'password_locked')).length,1);

 await r.restart();
 assert.deepEqual(await checked(await signIn(newPassword),403),unknown);
 assert.equal((await authenticate(r,worker.key)).response.status,200,'the lock affects only password sign-in');
 r.now+=60000;
 login=await signIn(newPassword);assert.equal(login.status,200);
 const timed=(await review()).config;
 await publish({...timed,groupPolicies:timed.groupPolicies.map(group=>group.groupId===B?{...group,lockoutAttempts:1,lockoutMinutes:null}:group)});
 assert.deepEqual(await checked(await signIn('WrongSynthetic'),403),unknown);
 r.now+=120000;
 assert.deepEqual(await checked(await signIn(newPassword),403),unknown,'automatic unlock can be disabled');
 const locked=(await checked(await factors(worker.cookie),200)).password;
 assert.equal(locked.locked,true);
 assert.equal(locked.lockedUntil,null);
 assert.equal((await authenticate(r,worker.key)).response.status,200);
 const replacement='ReplacementSynthetic!456';
 await checked(await set(replacement),200);
 login=await signIn(replacement);assert.equal(login.status,200);
 const current=(await review()).config;
 await publish({...current,enabled:false});
 assert.equal((await r.call('/api/auth/me',{cookie:cookieOf(login)})).status,401);
 assert.deepEqual(await checked(await signIn(replacement),403),unknown);
});
