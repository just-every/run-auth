import {pbkdf2,timingSafeEqual} from 'node:crypto';
import {all,AuthError,b64,email,EMAIL_MAX_AGE,fail,json,one,random,requireSession,returnPath,run,unb64} from '../core.mjs';
import {permitsSession} from '../domain-policy.mjs';
import {authority,freshLocalEmail,requireAuthority,requireLocalEmail} from '../local-email.mjs';
import {notificationApp,notifyNewDevice} from '../notifications/index.mjs';
import {prepareSession} from '../session-write.mjs';
import {passwordPolicyPublished,recoveryDefaultClause} from './password-policy.mjs';
import {factorCommit} from './writes.mjs';

const ATTEMPT_LIMIT=10,LOCK_MS=15*60000;
const MIN_LENGTH=12,MAX_LENGTH=256;
const DUMMY_BYTES=new Uint8Array(32);
const refused=()=>fail('password_signin_refused',403);

// This store uses PBKDF2-HMAC-SHA256 with a 256-bit random salt and verifier.
// Keep these parameters for existing rows if a future migration adds a new KDF.
const derive=(password,salt)=>new Promise((resolve,reject)=>{
 pbkdf2(password,salt,600000,32,'sha256',(error,bytes)=>error?reject(error):resolve(bytes));
});
const validPassword=value=>typeof value==='string'&&value.length<=MAX_LENGTH&&value.isWellFormed();

export function groupPasswordGuard(ctx,personId) {
 const now=ctx.now();
 return {
  clause:`EXISTS(
   SELECT 1 FROM oa_operators p JOIN auth_emails e ON e.person_id=p.id
   JOIN auth_group_members m ON m.person_id=p.id JOIN auth_password_groups g ON g.group_id=m.group_id
   WHERE p.id=? AND p.status='active' AND NOT EXISTS(SELECT 1 FROM auth_password_policy_versions) AND NOT (${recoveryDefaultClause}) AND e.proof_kind='work' AND e.verified_at>? AND e.verified_at<=?
   AND EXISTS(SELECT 1 FROM auth_passkeys k WHERE k.person_id=p.id)
   AND NOT EXISTS(SELECT 1 FROM auth_onboarding h WHERE h.person_id=p.id AND (h.start_at>? OR h.rescinded_at IS NOT NULL))
   AND (p.role='owner' OR NOT EXISTS(SELECT 1 FROM oa_domain_rules r WHERE r.domain=substr(p.email,instr(p.email,'@')+1)))
  )`,
  args:[personId,now-EMAIL_MAX_AGE,now,now],
 };
}

export async function passwordSignInEnabled(ctx) {
 return Boolean(await one(ctx,'SELECT 1 FROM auth_password_groups LIMIT 1'));
}

export async function passwordGroupsModel(ctx) {
 if(await passwordPolicyPublished(ctx))return undefined;
 return all(ctx,`SELECT g.id,g.name,pg.group_id IS NOT NULL AS enabled
  FROM auth_groups g LEFT JOIN auth_password_groups pg ON pg.group_id=g.id ORDER BY g.name`);
}

export async function configurePasswordGroup(ctx,request,data) {
 const s=await requireSession(ctx,request,true);
 requireLocalEmail(ctx,s);
 const {groupId,enabled}=data??{};
 if(typeof groupId!=='string'||![true,false,'true','false'].includes(enabled))fail('invalid_password_group');
 const enable=enabled===true||enabled==='true',guard=authority(ctx,s,['owner','admin']);
 const unpublished=`NOT EXISTS(SELECT 1 FROM auth_password_policy_versions) AND NOT (${recoveryDefaultClause})`;
 const statement=enable
  ?ctx.db.prepare(`INSERT INTO auth_password_groups(group_id) SELECT id FROM auth_groups WHERE id=? AND ${guard.clause} AND ${unpublished} ON CONFLICT DO NOTHING`)
  :ctx.db.prepare(`DELETE FROM auth_password_groups WHERE group_id=? AND ${guard.clause} AND ${unpublished}`);
 const [changed]=await ctx.db.batch([
  statement.bind(groupId,...guard.args),
  ctx.db.prepare('INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,?,?,? WHERE changes()=1')
   .bind(s.person_id,enable?'password_group_enabled':'password_group_disabled',groupId,ctx.now()),
 ]);
 if(!changed.meta.changes) {
  await requireAuthority(ctx,s,guard);
  if(await passwordPolicyPublished(ctx))fail('password_policy_changed',409);
  if(!await one(ctx,'SELECT 1 FROM auth_groups WHERE id=?',groupId))fail('group_not_found',404);
 }
 return json({ok:true});
}

export async function passwordAccountModel(ctx,s) {
 const eligible=groupPasswordGuard(ctx,s.person_id);
 if(!(await one(ctx,`SELECT ${eligible.clause} AS held`,...eligible.args)).held)return null;
 const stored=await one(ctx,'SELECT locked_until FROM auth_password_credentials WHERE person_id=?',s.person_id);
 return {
  configured:Boolean(stored),lockedUntil:stored?.locked_until>ctx.now()?stored.locked_until:null,
  canSet:JSON.parse(s.amr).includes('hwk')&&freshLocalEmail(ctx,s),minLength:MIN_LENGTH,maxLength:MAX_LENGTH,
 };
}

export async function setPassword(ctx,request,data) {
 const s=await requireSession(ctx,request);
 if(!JSON.parse(s.amr).includes('hwk'))fail('passkey_required',403);
 requireLocalEmail(ctx,s);
 const {password,confirmation}=data??{};
 if(!validPassword(password)||[...password].length<MIN_LENGTH)fail('invalid_password_length');
 if(password!==confirmation)fail('password_confirmation_mismatch');
 const eligible=groupPasswordGuard(ctx,s.person_id);
 if(!(await one(ctx,`SELECT ${eligible.clause} AS held`,...eligible.args)).held)fail('password_not_enabled',403);
 const salt=crypto.getRandomValues(new Uint8Array(32)),verifier=await derive(password,salt);
 const guard=authority(ctx,s),current=groupPasswordGuard(ctx,s.person_id);
 guard.clause+=` AND ${current.clause}`;guard.args.push(...current.args);
 await factorCommit(ctx,s,guard,'password_set',(q,held)=>[
  q(`INSERT INTO auth_password_credentials(person_id,revision,salt,verifier) SELECT ?,?,?,? WHERE ${held}
   ON CONFLICT(person_id) DO UPDATE SET revision=excluded.revision,salt=excluded.salt,verifier=excluded.verifier,failed_attempts=0,locked_until=0`,
  s.person_id,random(),b64(salt),b64(verifier)),
  q(`UPDATE auth_sessions SET revoked_at=? WHERE person_id=? AND revoked_at IS NULL AND amr LIKE '%"pwd"%' AND ${held}`,ctx.now(),s.person_id),
 ]);
 return json({ok:true});
}

export async function signInWithPassword(ctx,request,data) {
 const address=email(data?.email),password=data?.password;
 if(!address||address.length>254||!validPassword(password)||!password.length)refused();
 const person=await one(ctx,"SELECT id,email,role,version FROM oa_operators WHERE email=? AND status='active'",address);
 const eligible=groupPasswordGuard(ctx,person?.id??null);
 const stored=await one(ctx,`SELECT revision,salt,verifier,locked_until FROM auth_password_credentials WHERE person_id=? AND ${eligible.clause}`,person?.id??null,...eligible.args);
 const usable=stored&&stored.locked_until<=ctx.now()&&await permitsSession(ctx,person,null);
 const actual=await derive(password,usable?unb64(stored.salt):DUMMY_BYTES);
 const matches=timingSafeEqual(actual,usable?unb64(stored.verifier):DUMMY_BYTES);
 if(!usable)refused();

 const now=ctx.now(),current=groupPasswordGuard(ctx,person.id);
 const credential='person_id=? AND revision=? AND locked_until<=?';
 const credentialArgs=[person.id,stored.revision,now];
 if(!matches) {
  // Count each concurrent failure once. A lock never slides, and the first
  // failure after expiry starts a new streak.
  await run(ctx,`UPDATE auth_password_credentials SET
   failed_attempts=CASE WHEN locked_until>0 THEN 1 ELSE failed_attempts+1 END,
   locked_until=CASE WHEN locked_until=0 AND failed_attempts+1>=? THEN ? ELSE 0 END
   WHERE ${credential} AND ${current.clause}`,ATTEMPT_LIMIT,now+LOCK_MS,...credentialArgs,...current.args);
  refused();
 }

 const guard={clause:`EXISTS(SELECT 1 FROM auth_password_credentials WHERE ${credential}) AND ${current.clause}`,
  args:[...credentialArgs,...current.args]};
 let prepared;
 try {
  prepared=await prepareSession(ctx,person.id,['pwd'],null,{personVersion:person.version,guard});
 } catch(error) {
  if(error instanceof AuthError&&error.status===403)refused();
  throw error;
 }
 const [inserted]=await ctx.db.batch([
  prepared.statement,
  ctx.db.prepare('UPDATE auth_password_credentials SET failed_attempts=0,locked_until=0 WHERE person_id=? AND EXISTS(SELECT 1 FROM auth_sessions WHERE id=?)').bind(person.id,prepared.id),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,created_at) SELECT person_id,'password_authenticated',created_at FROM auth_sessions WHERE id=?").bind(prepared.id),
 ]);
 if(!inserted.meta.changes)refused();
 const returnTo=returnPath(data.returnTo);
 const deviceHeader=await notifyNewDevice(ctx,{personId:person.id,sessionId:prepared.id,request,app:await notificationApp(ctx,returnTo,request)});
 const response=json({ok:true,returnTo},200,{'set-cookie':prepared.header});
 if(deviceHeader)response.headers.append('set-cookie',deviceHeader);
 return response;
}
