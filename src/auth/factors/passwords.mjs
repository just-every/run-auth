import {scrypt,timingSafeEqual} from 'node:crypto';
import {AuthError,b64,challenge,consumeChallenge,email,fail,hash,json,one,random,requireSession,returnPath,run,unb64} from '../core.mjs';
import {permitsSession} from '../domain-policy.mjs';
import {authority,freshLocalEmail,requireLocalEmail} from '../local-email.mjs';
import {notificationApp,notifyNewDevice} from '../notifications/index.mjs';
import {passkeyAuthenticationOptions,verifyPasskeyAssertion} from '../passkeys.mjs';
import {prepareSession} from '../session-write.mjs';
import {factorCommit} from './writes.mjs';

const setting='workforce_passwords';
const enabled=`EXISTS(SELECT 1 FROM auth_settings WHERE key='${setting}' AND value='on')`;
const eligible=`EXISTS(SELECT 1 FROM oa_operators WHERE id=? AND status='active' AND role='member' AND version=?)
 AND NOT EXISTS(SELECT 1 FROM auth_role_grants WHERE person_id=? AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM auth_onboarding WHERE person_id=? AND (start_at>? OR rescinded_at IS NOT NULL))
 AND NOT EXISTS(SELECT 1 FROM oa_domain_rules WHERE domain=?)
 AND EXISTS(SELECT 1 FROM auth_passkeys WHERE person_id=?)`;
const passwordSession=`amr LIKE '%"pwd"%'`;
const lockout=10;
const proofLifetime=5*60000;
const dummySalt='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const saltOptions={N:32768,r:8,p:3,maxmem:40*1024*1024};
const derive=(password,salt)=>new Promise((resolve,reject)=>{
 scrypt(password,unb64(salt),32,saltOptions,(error,digest)=>error?reject(error):resolve(digest));
});
const validInput=value=>typeof value==='string'&&value.length>0&&value.length<=1024;
const eligibility=(ctx,personId,version,address)=>[personId,version,personId,personId,ctx.now(),address.split('@')[1],personId];

export async function passwordsEnabled(ctx) {
 return Boolean((await one(ctx,`SELECT ${enabled} AS enabled`)).enabled);
}

export async function passwordRecoveryEligible(ctx,person) {
 return Boolean((await one(ctx,`SELECT (${enabled} AND ${eligible}) AS eligible`,...eligibility(ctx,person.id,person.version,person.email))).eligible);
}

export async function configurePasswords(ctx,request,data) {
 const s=await requireSession(ctx,request,true);requireLocalEmail(ctx,s);
 if(s.role!=='owner')fail('owner_required',403);
 if(!['on','off'].includes(data?.enabled))fail('invalid_password_setting');
 await factorCommit(ctx,s,authority(ctx,s,['owner']),'password_compatibility_changed',(q,held)=>[
  q(`INSERT INTO auth_settings(key,value) SELECT ?,? WHERE ${held} ON CONFLICT(key) DO UPDATE SET value=excluded.value`,setting,data.enabled),
  ...(data.enabled==='off'?[q(`UPDATE auth_sessions SET revoked_at=? WHERE revoked_at IS NULL AND ${passwordSession} AND ${held}`,ctx.now())]:[]),
 ]);
 return json({ok:true});
}

export async function passwordSignIn(ctx,request,data) {
 const refused=()=>fail('password_sign_in_refused',403);
 if(!await passwordsEnabled(ctx)||!validInput(data?.password))refused();
 const address=email(data.email);
 const row=address&&await one(ctx,`SELECT w.*,p.email FROM auth_passwords w JOIN oa_operators p ON p.id=w.person_id
  WHERE p.email=? AND w.person_version=p.version AND p.status='active' AND p.role='member'`,address);
 const digest=await derive(data.password,row?.salt??dummySalt);
 const matches=timingSafeEqual(digest,unb64(row?.digest??dummySalt));
 if(!row||row.failed_attempts>=lockout)refused();
 const args=eligibility(ctx,row.person_id,row.person_version,row.email);
 if(!matches) {
  await run(ctx,`UPDATE auth_passwords SET failed_attempts=failed_attempts+1
   WHERE person_id=? AND revision=? AND failed_attempts<? AND ${enabled} AND ${eligible}`,row.person_id,row.revision,lockout,...args);
  refused();
 }
 const guard={clause:`${enabled} AND ${eligible} AND EXISTS(SELECT 1 FROM auth_passwords WHERE person_id=? AND revision=? AND failed_attempts<?)`,
  args:[...args,row.person_id,row.revision,lockout]};
 let prepared;
 try {prepared=await prepareSession(ctx,row.person_id,['pwd'],null,{personVersion:row.person_version,guard});}
 catch(error) {if(error instanceof AuthError)refused();throw error;}
 const returnTo=returnPath(data.returnTo);
 const [inserted]=await ctx.db.batch([
  prepared.statement,
  ctx.db.prepare('UPDATE auth_passwords SET failed_attempts=0 WHERE person_id=? AND failed_attempts>0 AND EXISTS(SELECT 1 FROM auth_sessions WHERE id=?)').bind(row.person_id,prepared.id),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,created_at) SELECT person_id,'password_authenticated',created_at FROM auth_sessions WHERE id=?").bind(prepared.id),
 ]);
 if(!inserted.meta.changes)refused();
 const response=json({ok:true,returnTo},200,{'set-cookie':prepared.header});
 const device=await notifyNewDevice(ctx,{personId:row.person_id,sessionId:prepared.id,request,app:await notificationApp(ctx,returnTo,request)});
 if(device)response.headers.append('set-cookie',device);
 return response;
}

export function passwordRecoveryEmailConfirmed(ctx,s) {
 return freshLocalEmail(ctx,s)&&!JSON.parse(s.amr).some(method=>['tap','onboarding','recovery_code'].includes(method));
}

export async function passwordRecovery(ctx,request,action,data) {
 if(!await passwordsEnabled(ctx))fail('password_recovery_unavailable',403);
 const s=await requireSession(ctx,request);requireLocalEmail(ctx,s);
 if(!passwordRecoveryEmailConfirmed(ctx,s))fail('enrollment_only',403);
 const operation=data?.operation;
 if(!['reset','unlock'].includes(operation))fail('invalid_password_operation');
 const purpose=`password-${operation}`,bound=await hash(s.id);
 const eligibilityArgs=eligibility(ctx,s.person_id,s.person_version,s.email);
 const guard=authority(ctx,s,['member']);
 guard.clause+=` AND ${enabled} AND ${eligible}`;
 guard.args.push(...eligibilityArgs);
 if(action==='options') {
  const options=await passkeyAuthenticationOptions(ctx);
  const transaction=await challenge(ctx,purpose,s.person_id,bound,{challenge:options.challenge},proofLifetime,guard);
  if(!transaction)fail('password_recovery_unavailable',403);
  return json({options,transaction});
 }
 if(action!=='verify')fail('not_found',404);
 if(typeof data.transaction!=='string')fail('invalid_challenge');
 const tx=await consumeChallenge(ctx,data.transaction,purpose,bound);
 if(tx.person_id!==s.person_id)fail('invalid_challenge');
 const {key,counter}=await verifyPasskeyAssertion(ctx,tx.payload.challenge,data.response,s.person_id);
 const row=await one(ctx,'SELECT * FROM auth_passwords WHERE person_id=?',s.person_id);
 if(operation==='unlock'&&row?.person_version!==s.person_version)fail('password_not_set',409);
 const revision=random();
 let salt=row?.salt,digest=row?.digest;
 if(operation==='reset') {
  const password=data.password;
  if(!validInput(password)||[...password].length<12)fail('invalid_new_password');
  if(row?.person_version===s.person_version&&timingSafeEqual(await derive(password,salt),unb64(digest)))fail('password_unchanged');
  salt=random();digest=b64(await derive(password,salt));
 }
 // Repeat authority, credential and version checks after WebAuthn and hashing.
 // An in-flight old-password login either commits before this batch and is
 // revoked by it, or sees the changed revision and cannot create a session.
 if(!await permitsSession(ctx,s))fail('password_recovery_unavailable',403);
 const commit=authority(ctx,s,['member']);
 commit.clause+=` AND ${enabled} AND ${eligible}
  AND EXISTS(SELECT 1 FROM auth_passkeys WHERE id=? AND person_id=? AND counter=? AND public_key=?)
  AND (SELECT revision FROM auth_passwords WHERE person_id=?) IS ?`;
 commit.args.push(...eligibility(ctx,s.person_id,s.person_version,s.email),key.id,s.person_id,key.counter,key.public_key,s.person_id,row?.revision??null);
 await factorCommit(ctx,s,commit,operation==='reset'?'password_reset':'password_unlocked',(q,held)=>[
  q(`INSERT INTO auth_passwords(person_id,person_version,revision,salt,digest) SELECT ?,?,?,?,? WHERE ${held}
   ON CONFLICT(person_id) DO UPDATE SET person_version=excluded.person_version,revision=excluded.revision,salt=excluded.salt,digest=excluded.digest,failed_attempts=0`,s.person_id,s.person_version,revision,salt,digest),
  q(`UPDATE auth_passkeys SET counter=?,last_used_at=? WHERE id=? AND person_id=? AND ${held}`,counter,ctx.now(),key.id,s.person_id),
  ...(operation==='reset'?[q(`UPDATE auth_sessions SET revoked_at=? WHERE person_id=? AND revoked_at IS NULL AND ${passwordSession} AND ${held}`,ctx.now(),s.person_id)]:[]),
 ]);
 return json({ok:true,message:operation==='reset'?'Password reset. Sign in with your new password.':'Password unlocked. You can sign in with your current password.'});
}
