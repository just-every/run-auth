import {all,challenge,consumeChallenge,EMAIL_MAX_AGE,fail,hash,json,limit,one,random,requireSession} from '../core.mjs';
import {employeeGuard} from '../decisions/policy.mjs';
import {authority,requireLocalEmail} from '../local-email.mjs';
import {appAccess,appAccessGuard,requireAppAccess} from '../onboarding/gate.mjs';
import {commit} from '../roles/commit.mjs';
import {roleState} from '../roles/state.mjs';
import {generateCA,proofMessage,publicKey,signCertificate,verifyProof} from './openssh.mjs';

const caRow=ctx=>one(ctx,'SELECT * FROM auth_ssh_ca WHERE id=1');
const caPublicKey=async ctx=>(await one(ctx,'SELECT public_key FROM auth_ssh_ca WHERE id=1'))?.public_key;
const targets=ctx=>all(ctx,'SELECT t.id,t.name,g.id AS groupId,g.name AS groupName FROM auth_ssh_targets t JOIN auth_groups g ON g.id=t.group_id ORDER BY t.name');
const principal=async(targetId,personId)=>'auth-'+await hash(JSON.stringify([targetId,personId]));
const hasPasskey=s=>JSON.parse(s.amr).includes('hwk');
const purpose='ssh_key_proof', proofLifetime=5*60000;
const validId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);

export async function sshModel(ctx,s) {
 const canIssue=hasPasskey(s)&&await appAccess(ctx,s);
 const canManage=canIssue&&['owner','admin'].includes(s.role);
 if(!canIssue)return {canIssue,canManage,caReady:false,assigned:[]};
 const [state,mappings,publicKey]=await Promise.all([roleState(ctx,s),targets(ctx),caPublicKey(ctx)]);
 const caReady=Boolean(publicKey);
 const entries=state.memberships.get(s.person_id);
 const assigned=await Promise.all(mappings.filter(t=>entries.has(t.groupId)).map(async t=>({...t,principal:await principal(t.id,s.person_id)})));
 if(!canManage)return {canIssue,canManage,caReady,assigned};
 const active=[...state.dir.people.values()].filter(p=>p.status==='active');
 const managed=await Promise.all(mappings.map(async t=>({...t,people:await Promise.all(active
  .filter(p=>state.memberships.get(p.id).has(t.groupId)).map(async p=>({email:p.email,principal:await principal(t.id,p.id)})))})));
 return {canIssue,canManage,caReady,assigned,managed,groups:state.dir.groups.map(({id,name})=>({id,name})),caPublicKey:publicKey};
}

async function assignment(ctx,s,targetId) {
 if(!validId(targetId))fail('ssh_access_denied',403);
 const state=await roleState(ctx,s);
 const target=await one(ctx,'SELECT id,name,group_id FROM auth_ssh_targets WHERE id=?',targetId);
 if(!target||!state.memberships.get(s.person_id).has(target.group_id))fail('ssh_access_denied',403);
 return {target,epoch:state.epoch};
}

const SESSION_EMAIL='EXISTS(SELECT 1 FROM auth_emails WHERE person_id=? AND verified_at>?)';

function adminGuard(ctx,s) {
 const guard=authority(ctx,s,['owner','admin']), gate=appAccessGuard(ctx,s);
 return {clause:`${guard.clause} AND ${gate.clause}`,args:[...guard.args,...gate.args]};
}

function insertCA(prepare,won,ca) {
 return prepare(`INSERT INTO auth_ssh_ca(id,public_key,sealed_private) SELECT 1,?,? WHERE ${won.clause} ON CONFLICT(id) DO NOTHING`,ca.publicKey,ca.sealedPrivate,...won.args);
}

export async function sshAction(ctx,request,action,data) {
 if(!data||typeof data!=='object'||Array.isArray(data))fail('invalid_ssh_request');
 if(action==='/ssh/create'||action==='/ssh/remove'||action==='/ssh/setup-ca') {
  const s=await requireSession(ctx,request,true);
  requireLocalEmail(ctx,s);
  if(action==='/ssh/setup-ca') {
   if(await caPublicKey(ctx))fail('ssh_ca_exists',409);
   const ca=await generateCA(ctx);
   const guard=adminGuard(ctx,s);
   guard.clause+=' AND NOT EXISTS(SELECT 1 FROM auth_ssh_ca WHERE id=1)';
   await commit(ctx,s,guard,'ssh.ca_created',null,{},(won,prepare)=>[insertCA(prepare,won,ca)]);
   return json({ok:true},201);
  }
  if(action==='/ssh/remove') {
   const target=await one(ctx,'SELECT id,name,group_id FROM auth_ssh_targets WHERE id=?',String(data.targetId??''))??fail('ssh_target_not_found',404);
   const guard=adminGuard(ctx,s);
   guard.clause+=' AND EXISTS(SELECT 1 FROM auth_ssh_targets WHERE id=?)';guard.args.push(target.id);
   await commit(ctx,s,guard,'ssh.target_removed',target.group_id,{target:target.name,groupId:target.group_id},(won,prepare)=>[
    prepare(`DELETE FROM auth_ssh_targets WHERE id=? AND ${won.clause}`,target.id,...won.args),
   ]);
   return json({ok:true});
  }
  const name=typeof data.name==='string'?data.name.trim():'',groupId=String(data.groupId??'');
  if(!name||name.length>80||/[\x00-\x1f\x7f]/.test(name))fail('invalid_ssh_target_name');
  if(!await one(ctx,'SELECT 1 FROM auth_groups WHERE id=?',groupId))fail('group_not_found',404);
  if(await one(ctx,'SELECT 1 FROM auth_ssh_targets WHERE name=?',name))fail('ssh_target_exists',409);
  const newCA=await caPublicKey(ctx)?null:await generateCA(ctx),id=random();
  // Build the guard after the asynchronous key generation so email freshness
  // and onboarding are checked as of the write.
  const guard=adminGuard(ctx,s);
  guard.clause+=' AND EXISTS(SELECT 1 FROM auth_groups WHERE id=?) AND NOT EXISTS(SELECT 1 FROM auth_ssh_targets WHERE name=?)';
  guard.args.push(groupId,name);
  await commit(ctx,s,guard,'ssh.target_created',groupId,{target:name,groupId},(won,prepare)=>[
   ...(newCA?[insertCA(prepare,won,newCA)]:[]),
   prepare(`INSERT INTO auth_ssh_targets(id,name,group_id) SELECT ?,?,? WHERE ${won.clause}`,id,name,groupId,...won.args),
  ]);
  return json({id},201);
 }

 const s=await requireSession(ctx,request);
 if(!hasPasskey(s))fail('ssh_passkey_required',403);
 await requireAppAccess(ctx,s);
 // Use the Auth session as the challenge binding, including after a browser
 // changes organizations. A signature from another session never suffices.
 const binding=await hash(s.id);
 if(action==='/ssh/options') {
  const {target}=await assignment(ctx,s,data.targetId);
  if(!await caPublicKey(ctx))fail('ssh_ca_unavailable',503);
  publicKey(data.publicKey);
  if(!await limit(ctx,'ssh-options:'+s.person_id,15,60000))fail('ssh_rate_limited',429);
  const key=data.publicKey.trim().split(/[ \t]+/,2).join(' ');
  const transaction=await challenge(ctx,purpose,s.person_id,binding,{targetId:target.id,key},proofLifetime);
  return json({transaction,message:proofMessage(transaction)});
 }

 if(!validId(data.transaction))fail('invalid_ssh_challenge',403);
 const proof=await consumeChallenge(ctx,data.transaction,purpose,binding);
 if(proof.person_id!==s.person_id)fail('invalid_ssh_challenge',403);
 const {target,epoch}=await assignment(ctx,s,proof.payload.targetId),blob=publicKey(proof.payload.key);
 await verifyProof(blob,data.transaction,data.signature);
 const ca=await caRow(ctx)??fail('ssh_ca_unavailable',503);
 const name=await principal(target.id,s.person_id);
 const {certificate,serial,expiresAt,fingerprint}=await signCertificate(ctx,ca,blob,name);
 // Re-read Auth sign-in policy after signing. The guarded receipt is the
 // release point: recheck the session, directory epoch and exact mapping in D1.
 await requireSession(ctx,request);
 const guard=employeeGuard(ctx,s,epoch), gate=appAccessGuard(ctx,s);
 guard.clause+=` AND ${gate.clause} AND ${SESSION_EMAIL} AND EXISTS(SELECT 1 FROM auth_ssh_targets WHERE id=? AND group_id=?) AND EXISTS(SELECT 1 FROM auth_ssh_ca WHERE id=1 AND public_key=?)`;
 guard.args.push(...gate.args,s.person_id,ctx.now()-EMAIL_MAX_AGE,target.id,target.group_id,ca.public_key);
 await commit(ctx,s,guard,'ssh.certificate_issued',s.person_id,{target:target.name,groupId:target.group_id,principal:name,serial,fingerprint,expiresAt});
 return json({certificate,principal:name,serial,expiresAt},201);
}

export const SSH_READ='/api/auth/ssh';
export const isSshAction=path=>['/ssh/create','/ssh/remove','/ssh/setup-ca','/ssh/options','/ssh/issue'].includes(path);
