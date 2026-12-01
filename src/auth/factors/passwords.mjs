import {timingSafeEqual} from 'node:crypto';
import {b64,challenge,consumeChallenge,fail,hash,json,one,random,requireSession,unb64} from '../core.mjs';
import {permitsSession} from '../domain-policy.mjs';
import {authority,freshLocalEmail,requireLocalEmail} from '../local-email.mjs';
import {passkeyAuthenticationOptions,verifyPasskeyAssertion} from '../passkeys.mjs';
import {derivePasswordVerifier} from './password.mjs';
import {groupPasswordGuard} from './password-groups.mjs';
import {passwordCharacters,passwordPolicyPublished,passwordRule,passwordRuleGuard,passwordSessions,recoveryDefaultClause} from './password-policy.mjs';
import {factorCommit} from './writes.mjs';

const setting='workforce_passwords';
const recoveryEnabled="EXISTS(SELECT 1 FROM auth_settings WHERE key='workforce_passwords' AND value IN ('on','group-recovery'))";

export async function passwordRecoveryEnabled(ctx) {
 return Boolean((await one(ctx,`SELECT ${recoveryEnabled} AS enabled`)).enabled);
}

export async function configurePasswords(ctx,request,data) {
 const s=await requireSession(ctx,request,true);
 requireLocalEmail(ctx,s);
 if(s.role!=='owner')fail('owner_required',403);
 if(!['on','off'].includes(data?.enabled))fail('invalid_password_setting');
 await factorCommit(ctx,s,authority(ctx,s,['owner']),'password_compatibility_changed',(q,held)=>[
  ...(data.enabled==='off'?[q(`UPDATE auth_sessions SET revoked_at=? WHERE revoked_at IS NULL AND ${passwordSessions}
   AND ${recoveryDefaultClause} AND NOT EXISTS(SELECT 1 FROM auth_password_policy_versions) AND ${held}`,ctx.now())]:[]),
  q(`INSERT INTO auth_settings(key,value)
   SELECT ?,CASE WHEN ?='off' THEN 'off'
    WHEN EXISTS(SELECT 1 FROM auth_password_groups) OR EXISTS(SELECT 1 FROM auth_password_policy_versions) THEN 'group-recovery'
    ELSE 'on' END WHERE ${held} ON CONFLICT(key) DO UPDATE SET value=excluded.value`,setting,data.enabled),
 ]);
 return json({ok:true});
}

export function passwordRecoveryEmailConfirmed(ctx,s) {
 return freshLocalEmail(ctx,s)&&!JSON.parse(s.amr).some(method=>['tap','onboarding','recovery_code'].includes(method));
}

export async function passwordRecovery(ctx,request,action,data) {
 if(!await passwordRecoveryEnabled(ctx))fail('password_recovery_unavailable',403);
 const s=await requireSession(ctx,request);
 requireLocalEmail(ctx,s);
 if(!passwordRecoveryEmailConfirmed(ctx,s))fail('enrollment_only',403);
 const operation=data?.operation;
 if(!['reset','unlock'].includes(operation))fail('invalid_password_operation');
 const rule=await passwordRule(ctx,s.person_id);
 const policyMode=await passwordPolicyPublished(ctx);
 if(policyMode&&!rule?.enabled)fail('password_recovery_unavailable',403);
 const recoveryGuard=()=>{
  const guard=authority(ctx,s,['member']);
  const eligible=policyMode?passwordRuleGuard(ctx,s.person_id,rule):groupPasswordGuard(ctx,s.person_id);
  guard.clause+=` AND ${recoveryEnabled} AND ${eligible.clause}
   AND NOT EXISTS(SELECT 1 FROM auth_role_grants WHERE person_id=? AND revoked_at IS NULL)
   AND EXISTS(SELECT 1 FROM auth_passkeys WHERE person_id=?)`;
  guard.args.push(...eligible.args,s.person_id,s.person_id);
  return guard;
 };
 const purpose=`password-${operation}`,bound=await hash(s.id);
 if(action==='options') {
  const options=await passkeyAuthenticationOptions(ctx);
  const transaction=await challenge(ctx,purpose,s.person_id,bound,{challenge:options.challenge},5*60000,recoveryGuard());
  if(!transaction)fail('password_recovery_unavailable',403);
  return json({options,transaction});
 }
 if(action!=='verify')fail('not_found',404);
 if(typeof data.transaction!=='string')fail('invalid_challenge');
 const tx=await consumeChallenge(ctx,data.transaction,purpose,bound);
 if(tx.person_id!==s.person_id)fail('invalid_challenge');
 const {key,counter}=await verifyPasskeyAssertion(ctx,tx.payload.challenge,data.response,s.person_id);
 const row=await one(ctx,'SELECT revision,salt,verifier FROM auth_password_credentials WHERE person_id=?',s.person_id);
 if(operation==='unlock'&&!row)fail('password_not_set',409);
 let salt=row?.salt,verifier=row?.verifier;
 if(operation==='reset') {
  const password=data.password,policy=policyMode?rule.policy:{minLength:12,required:[]};
  if(typeof password!=='string'||password.length>(policyMode?1024:256)||!password.isWellFormed()||
   [...password].length<policy.minLength||policy.required.some(kind=>!passwordCharacters[kind].test(password)))fail('weak_password');
  if(row&&timingSafeEqual(await derivePasswordVerifier(password,unb64(salt)),unb64(verifier)))fail('password_unchanged');
  salt=random();
  verifier=b64(await derivePasswordVerifier(password,unb64(salt)));
 }
 if(!await permitsSession(ctx,s))fail('password_recovery_unavailable',403);
 const guard=recoveryGuard();
 const commit={clause:`${guard.clause}
  AND EXISTS(SELECT 1 FROM auth_passkeys WHERE id=? AND person_id=? AND counter=? AND public_key=?)
  AND (SELECT revision FROM auth_password_credentials WHERE person_id=?) IS ?`,
  args:[...guard.args,key.id,s.person_id,key.counter,key.public_key,s.person_id,row?.revision??null]};
 await factorCommit(ctx,s,commit,operation==='reset'?'password_reset':'password_unlocked',(q,held)=>[
  q(`INSERT INTO auth_password_credentials(person_id,revision,salt,verifier) SELECT ?,?,?,? WHERE ${held}
   ON CONFLICT(person_id) DO UPDATE SET revision=excluded.revision,salt=excluded.salt,verifier=excluded.verifier,failed_attempts=0,locked_until=0`,s.person_id,random(),salt,verifier),
  q(`UPDATE auth_passkeys SET counter=?,last_used_at=? WHERE id=? AND person_id=? AND ${held}`,counter,ctx.now(),key.id,s.person_id),
  ...(operation==='reset'?[q(`UPDATE auth_sessions SET revoked_at=? WHERE person_id=? AND revoked_at IS NULL AND ${passwordSessions} AND ${held}`,ctx.now(),s.person_id)]:[]),
 ],{authorityGuard:authority(ctx,s,['member']),conflict:'password_state_changed'});
 return json({ok:true,message:operation==='reset'?'Password reset. Sign in with your new password.':'Password unlocked. You can sign in with your current password.'});
}
