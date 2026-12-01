import {pbkdf2,timingSafeEqual} from 'node:crypto';
import {AuthError,b64,email,fail,json,one,random,requireSession,returnPath,unb64} from '../core.mjs';
import {authority,requireLocalEmail} from '../local-email.mjs';
import {notifyNewDevice,notificationApp} from '../notifications/index.mjs';
import {prepareSession} from '../session-write.mjs';
import {passwordCharacters,passwordRule,passwordRuleGuard,passwordPolicyPublished,passwordsEnabled,passwordSessions} from './password-policy.mjs';
import * as groups from './password-groups.mjs';
import {factorCommit} from './writes.mjs';

const iterations=600000;
const dummySalt=new Uint8Array(32);
const dummyVerifier=new Uint8Array(32);
const passwordValue=value=>typeof value==='string'&&value.length>0&&value.length<=1024?value:null;
export const derivePasswordVerifier=(value,salt)=>new Promise((resolve,reject)=>{
 pbkdf2(value,salt,iterations,32,'sha256',(error,key)=>error?reject(error):resolve(key));
});
const credentials=(ctx,id)=>one(ctx,'SELECT * FROM auth_password_credentials WHERE person_id=?',id);
const indefiniteLock=-1;
const usable=`(locked_until IS NULL OR locked_until BETWEEN 0 AND ?)`;
const locked=(deadline,now)=>deadline===indefiniteLock||deadline>now;

export async function passwordModel(ctx,s) {
 const rule=await passwordRule(ctx,s.person_id);
 if(!rule?.enabled)return null;
 const stored=await credentials(ctx,s.person_id);
 const deadline=stored?.locked_until;
 return {policy:rule.policy,configured:Boolean(stored),locked:locked(deadline,ctx.now()),lockedUntil:deadline>ctx.now()?deadline:null};
}

export async function setPassword(ctx,request,data) {
 if(!await passwordPolicyPublished(ctx)&&(data?.confirmation!==undefined||await groups.passwordSignInEnabled(ctx)))return groups.setPassword(ctx,request,data);
 const s=await requireSession(ctx,request);
 if(!JSON.parse(s.amr).includes('hwk'))fail('passkey_required',403);
 requireLocalEmail(ctx,s);

 const rule=await passwordRule(ctx,s.person_id);
 if(!rule?.enabled)fail('password_unavailable',403);
 const value=passwordValue(data?.password);
 if(!value)fail('invalid_password');
 if([...value].length<rule.policy.minLength||rule.policy.required.some(kind=>!passwordCharacters[kind].test(value)))fail('weak_password');

 const previous=await credentials(ctx,s.person_id),revision=random();
 const salt=crypto.getRandomValues(new Uint8Array(32)),verifier=b64(await derivePasswordVerifier(value,salt));
 const proof=authority(ctx,s),effective=passwordRuleGuard(ctx,s.person_id,rule);
 const guard={clause:`${proof.clause} AND ${effective.clause}
 AND (SELECT revision FROM auth_password_credentials WHERE person_id=?) IS ?`,
 args:[...proof.args,...effective.args,s.person_id,previous?.revision??null]};
 await factorCommit(ctx,s,guard,'password_changed',(q,held)=>[
  q(`INSERT INTO auth_password_credentials(person_id,revision,salt,verifier) SELECT ?,?,?,? WHERE ${held}
   ON CONFLICT(person_id) DO UPDATE SET revision=excluded.revision,salt=excluded.salt,verifier=excluded.verifier,failed_attempts=0,locked_until=0`,
  s.person_id,revision,b64(salt),verifier),
  q(`UPDATE auth_sessions SET revoked_at=? WHERE person_id=? AND ${passwordSessions} AND revoked_at IS NULL AND ${held}`,ctx.now(),s.person_id),
 ],{authorityGuard:proof,subject:s.person_id,conflict:'password_state_changed'});
 return json({ok:true,message:'Password saved.'});
}

export async function passwordSignInEnabled(ctx) {
 return await passwordPolicyPublished(ctx)?passwordsEnabled(ctx):groups.passwordSignInEnabled(ctx);
}

export async function passwordSignIn(ctx,request,data) {
 if(!await passwordPolicyPublished(ctx))return groups.signInWithPassword(ctx,request,data);
 const refused=()=>fail('invalid_password_sign_in',403);
 const address=email(data?.email),value=passwordValue(data?.password);
 if(!address||!value)return refused();
 const person=await one(ctx,"SELECT id,version FROM oa_operators WHERE email=? AND status='active'",address);
 const rule=person&&await passwordRule(ctx,person.id);
 const stored=rule?.enabled?await credentials(ctx,person.id):null;
 // Unknown, disabled, and locked accounts use the same denial and key derivation.
 const key=await derivePasswordVerifier(value,stored?unb64(stored.salt):dummySalt);
 const verified=timingSafeEqual(key,stored?unb64(stored.verifier):dummyVerifier);
 if(!stored)return refused();
 const now=ctx.now();
 if(locked(stored.locked_until,now))return refused();
 const effective=passwordRuleGuard(ctx,person.id,rule);
 const sameIdentity='EXISTS(SELECT 1 FROM oa_operators WHERE id=? AND version=? AND email=?)';
 const identityArgs=[person.id,person.version,address];
 if(!verified) {
  // Each failure updates the live counter, so concurrent attempts cannot overwrite one another.
  const nextCount='CASE WHEN locked_until=0 THEN failed_attempts+1 ELSE 1 END';
  const deadline=rule.policy.lockoutMinutes===null?indefiniteLock:now+rule.policy.lockoutMinutes*60000;
  await ctx.db.batch([
   ctx.db.prepare(`UPDATE auth_password_credentials SET failed_attempts=${nextCount},
    locked_until=CASE WHEN (${nextCount})>=? THEN ? ELSE 0 END
    WHERE person_id=? AND revision=? AND ${usable} AND ${effective.clause} AND ${sameIdentity}`)
    .bind(rule.policy.lockoutAttempts,deadline,person.id,stored.revision,now,...effective.args,...identityArgs),
   ctx.db.prepare(`INSERT INTO auth_activity(actor_id,event,subject_id,created_at)
    SELECT person_id,'password_locked',person_id,? FROM auth_password_credentials
    WHERE changes()=1 AND person_id=? AND locked_until=?`).bind(now,person.id,deadline),
  ]);
  return refused();
 }

 const guard={clause:`${effective.clause} AND ${sameIdentity}
 AND EXISTS(SELECT 1 FROM auth_password_credentials WHERE person_id=? AND revision=? AND ${usable})`,
 args:[...effective.args,...identityArgs,person.id,stored.revision,now]};
 let prepared;
 try {
  prepared=await prepareSession(ctx,person.id,['pwd'],null,{personVersion:person.version,guard});
 } catch(error) {
  if(error instanceof AuthError)return refused();
  throw error;
 }
 const [inserted]=await ctx.db.batch([
  prepared.statement,
  ctx.db.prepare('UPDATE auth_password_credentials SET failed_attempts=0,locked_until=0 WHERE person_id=? AND EXISTS(SELECT 1 FROM auth_sessions WHERE id=?)').bind(person.id,prepared.id),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,created_at) SELECT person_id,'password_authenticated',created_at FROM auth_sessions WHERE id=?").bind(prepared.id),
 ]);
 if(!inserted.meta.changes)return refused();
 const returnTo=returnPath(data.returnTo);
 const response=json({ok:true,returnTo},200,{'set-cookie':prepared.header});
 const deviceHeader=await notifyNewDevice(ctx,{personId:person.id,sessionId:prepared.id,request,app:await notificationApp(ctx,returnTo,request)});
 if(deviceHeader)response.headers.append('set-cookie',deviceHeader);
 return response;
}
