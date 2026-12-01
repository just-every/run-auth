import {checkNetworkZone,networkZoneGuard} from '../factors/network-zones.mjs';
import {fail,json,one,random,requireSession} from '../core.mjs';
import {factorPolicyGuard,requireFactorAssurance} from '../factors/policy.mjs';
import {seal,unseal} from '../keys.mjs';
import {appAccessGuard} from '../onboarding/gate.mjs';
import {endpoint} from '../saml/apps.mjs';
import {assignment,assignmentGuard} from '../workforce/directory.mjs';

const appQuery=`SELECT a.id,a.launch_url,r.username_selector,r.password_selector
 FROM auth_apps a JOIN auth_swa_apps r ON r.app_id=a.id WHERE a.disabled_at IS NULL`;
const unavailable=()=>fail('launcher_access_unavailable',403);
const credentialLabel=(ctx,app,person)=>JSON.stringify(['swa',ctx.organizationId??'root',app,person]);

function bounded(value,length,error) {
 if(typeof value!=='string'||!value.length||value.length>length||value.includes('\0'))fail(error);
 return value;
}

const trimmed=(value,length,error)=>bounded(typeof value==='string'?value.trim():null,length,error);

function swaUrl(ctx,value) {
 const url=new URL(endpoint(ctx,bounded(value,2048,'invalid_swa_url'),'swa_url'));
 // A DNS hostname beginning with `127.` does not imply a loopback address.
 if(url.protocol==='http:'&&/^127\./.test(url.hostname)&&!/^127(?:\.\d{1,3}){3}$/.test(url.hostname))fail('invalid_swa_url');
 return url.href;
}

export async function createSwaApp(ctx,actor,data) {
 const name=trimmed(data?.name,120,'invalid_name');
 const url=swaUrl(ctx,data?.launchUrl);
 const username=trimmed(data.usernameSelector,256,'invalid_swa_selectors');
 const password=trimmed(data.passwordSelector,256,'invalid_swa_selectors');
 if(username===password)fail('invalid_swa_selectors');
 const id=random(),now=ctx.now(),g=actor.guard;
 const q=(sql,...args)=>ctx.db.prepare(sql).bind(...args);
 const [created]=await ctx.db.batch([
  q(`INSERT INTO auth_apps(id,name,launch_url,entity_id,acs,name_id_format,sign,digest,created_by,created_at,updated_at)
   SELECT ?,?,?,?,'[]','persistent','response','sha256',?,?,? WHERE ${g.clause}
   AND NOT EXISTS(${appQuery} AND a.launch_url=?)`,id,name,url,'swa:'+id,actor.actorId,now,now,...g.args,url),
  q('INSERT INTO auth_swa_apps(app_id,username_selector,password_selector) SELECT ?,?,? WHERE changes()>0',id,username,password),
  q("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,'company_app_created',?,? WHERE changes()>0",actor.actorId,id,now),
 ]);
 if(!created.meta.changes){await actor.assertAuthority();fail('swa_url_in_use',409);}
 return json({id,name},201);
}

function liveAccess(ctx,s,app) {
 const session=appAccessGuard(ctx,s),assigned=assignmentGuard(ctx,app.id,s.person_id),factor=factorPolicyGuard(ctx,s,app.id);
 return {
  clause:`(${session.clause}) AND (${assigned.clause}) AND (${factor.clause})
   AND EXISTS(${appQuery} AND a.id=? AND a.launch_url=?)`,
  args:[...session.args,...assigned.args,...factor.args,app.id,app.launch_url],
 };
}

export async function saveSwaCredential(ctx,request,data) {
 const s=await requireSession(ctx,request),id=String(data?.appId??'');
 const app=await one(ctx,appQuery+' AND a.id=?',id);
 if(!app||!await assignment(ctx,id,s.person_id))unavailable();
 await requireFactorAssurance(ctx,s,id);
 const username=bounded(data.username,1024,'invalid_swa_credential');
 const password=bounded(data.password,4096,'invalid_swa_credential');
 const sealed=await seal(ctx,credentialLabel(ctx,id,s.person_id),{username,password});
 const guard=liveAccess(ctx,s,app);
 const [saved]=await ctx.db.batch([
  ctx.db.prepare(`INSERT INTO auth_swa_credentials(app_id,person_id,sealed_credential) SELECT ?,?,? WHERE ${guard.clause}
   ON CONFLICT(app_id,person_id) DO UPDATE SET sealed_credential=excluded.sealed_credential`).bind(id,s.person_id,sealed,...guard.args),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,'swa_credential_saved',?,? WHERE changes()>0").bind(s.person_id,id,ctx.now()),
 ]);
 if(!saved.meta.changes)unavailable();
 return json({ok:true,message:'App sign-in saved.'});
}

export async function fillSwaCredential(ctx,request,data) {
 const s=await requireSession(ctx,request);
 const pageUrl=swaUrl(ctx,data?.pageUrl);
 const app=await one(ctx,appQuery+' AND a.launch_url=?',pageUrl);
 if(!app||!await assignment(ctx,app.id,s.person_id))unavailable();
 await requireFactorAssurance(ctx,s,app.id);
 const zone=await checkNetworkZone(ctx,s,app.id,'Password app sign-in');
 if(!zone.allowed)unavailable();
 const stored=await one(ctx,'SELECT sealed_credential FROM auth_swa_credentials WHERE app_id=? AND person_id=?',app.id,s.person_id);
 if(!stored)fail('swa_credential_required',404);
 const credential=await unseal(ctx,credentialLabel(ctx,app.id,s.person_id),stored.sealed_credential);
 // Recheck after decryption and authorize the release in the audit write.
 const fresh=await requireSession(ctx,request);
 const guard=liveAccess(ctx,fresh,app);
 const network=networkZoneGuard(app.id,zone.revision);
 const release=await ctx.db.prepare(`INSERT INTO auth_activity(actor_id,event,subject_id,created_at)
  SELECT ?,'swa_credential_released',?,? WHERE ${guard.clause} AND ${network.clause}
  AND EXISTS(SELECT 1 FROM auth_swa_credentials WHERE app_id=? AND person_id=? AND sealed_credential=?)`)
  .bind(s.person_id,app.id,ctx.now(),...guard.args,...network.args,app.id,s.person_id,stored.sealed_credential).run();
 if(!release.meta.changes)unavailable();
 return json({pageUrl:app.launch_url,usernameSelector:app.username_selector,passwordSelector:app.password_selector,...credential});
}
