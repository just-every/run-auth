import {auditDetail,fail,json,one,random,requireSession} from '../core.mjs';
import {authority,requireAuthority,requireLocalEmail} from '../local-email.mjs';

const POLICY='oidc_country_policy';
const PROOF='oidc-country-passkey';
const CONSENT='oidc-country-consent';
const FEED='cloudflare_request_cf';

export function trustedCountry(ctx,request) {
 if(ctx.local)return null;
 const country=request.cf?.country;
 // Cloudflare uses XX for unknown and T1 for Tor. Neither is a country.
 return typeof country==='string'&&/^[A-Z]{2}$/.test(country)&&country!=='XX'?country:null;
}
async function loadPolicy(ctx) {
 const row=await one(ctx,'SELECT value FROM auth_settings WHERE key=?',POLICY);
 return {stored:row?.value??null,policy:row?JSON.parse(row.value):{mode:'off',missing:'passkey',revision:'default'}};
}
export async function countryPolicy(ctx) {return (await loadPolicy(ctx)).policy;}

export async function configureCountryPolicy(ctx,request,data) {
 const s=await requireSession(ctx,request,true);requireLocalEmail(ctx,s);
 const {mode,missing}=data;
 if(!['off','passkey'].includes(mode)||!['allow','passkey','deny'].includes(missing))fail('invalid_country_policy');
 const policy={mode,missing,revision:random()},guard=authority(ctx,s,['owner','admin']);
 const [changed]=await ctx.db.batch([
  ctx.db.prepare(`INSERT INTO auth_settings(key,value) SELECT ?,? WHERE ${guard.clause} ON CONFLICT(key) DO UPDATE SET value=excluded.value`).bind(POLICY,JSON.stringify(policy),...guard.args),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,created_at) SELECT ?,'oidc_country_policy_changed',? WHERE changes()=1").bind(s.person_id,ctx.now()),
  ctx.db.prepare('INSERT INTO auth_activity_details(activity_id,detail) SELECT last_insert_rowid(),? WHERE changes()=1').bind(JSON.stringify(policy)),
 ]);
 if(!changed.meta.changes){await requireAuthority(ctx,s,guard);fail('country_policy_changed',409);}
 return json({policy});
}

const knownCountry=`EXISTS(SELECT 1 FROM auth_oidc_country_history WHERE person_id=? AND country=?)`;
const exactPasskey=`EXISTS(SELECT 1 FROM auth_challenges WHERE id=? AND purpose='${PROOF}' AND person_id=? AND binding_hash=? AND expires_at>?)`;
const proofArgs=(ctx,s,loginId)=>[loginId,s.person_id,s.id,ctx.now()];

// CF metadata is captured from the current browser request before routing.
// Only a passkey assertion for this exact login, person and country can step up.
export async function countryDecision(ctx,s,login=null) {
 const {stored,policy}=await loadPolicy(ctx),country=ctx.requestCountry??null;
 const guard={clause:'(SELECT value FROM auth_settings WHERE key=?) IS ?',args:[POLICY,stored]};
 if(policy.mode==='off')return {result:'allow',guard};
 const known=country!==null&&await one(ctx,`SELECT ${knownCountry} AS found`,s.person_id,country);
 const signal=country===null?'unavailable':known.found?'known':'new';
 const action=signal==='unavailable'?policy.missing:signal==='new'?'passkey':'allow';
 const stepUp={country,revision:policy.revision,personId:s.person_id};
 const matches=login?.countryStepUp?.personId===s.person_id&&login.countryStepUp.country===country&&login.countryStepUp.revision===policy.revision;
 const proofId=login?.countryStepUp?.proofId;
 let result=action;
 if(action==='passkey'&&matches&&proofId&&(await one(ctx,`SELECT ${exactPasskey} AS found`,...proofArgs(ctx,s,proofId))).found) {
  result='passkey_verified';
  guard.clause+=' AND '+exactPasskey;guard.args.push(...proofArgs(ctx,s,proofId));
 } else if(signal==='known') {
  guard.clause+=' AND '+knownCountry;guard.args.push(s.person_id,country);
 }
 return {result,stepUp,guard,detail:{signal:'new_country',value:signal,country:country??'unavailable',source:FEED,feedVersion:'unavailable',policyRevision:policy.revision,result}};
}

export const countryDecisionAudit=(ctx,s,appId,decision)=>auditDetail(ctx,s.person_id,'oidc_country_decision',appId,decision.detail);

export function countryHistoryWrite(ctx,s,decision,condition='1',args=[]) {
 if(!decision.detail||JSON.parse(s.amr).every(method=>method==='dev'))return [];
 // Reusing a session refreshes its position without adding another entry.
 return [ctx.db.prepare(`INSERT OR REPLACE INTO auth_oidc_country_history(person_id,session_id,country) SELECT ?,?,? WHERE ${condition}`).bind(s.person_id,s.id,decision.stepUp.country??'',...args)];
}

export function countryProofWrite(ctx,sessionId,proof) {
 return ctx.db.prepare(`INSERT INTO auth_challenges(id,purpose,person_id,binding_hash,payload,expires_at)
 SELECT ?,?,person_id,id,'{}',? FROM auth_sessions WHERE id=? ON CONFLICT(id) DO NOTHING`).bind(proof.id,PROOF,proof.expiresAt,sessionId);
}

// Offline consent is a continuation of this browser authorization. Keep the
// location and exact passkey binding until the employee approves or it expires.
export function countryConsentWrite(ctx,id,s,login) {
 return ctx.db.prepare(`INSERT INTO auth_challenges(id,purpose,person_id,binding_hash,payload,expires_at)
 SELECT ?,?,?,?,?,? WHERE changes()=1`).bind(id,CONSENT,s.person_id,s.id,JSON.stringify({country:ctx.requestCountry??null,login:login?.countryStepUp?{countryStepUp:login.countryStepUp}:null}),ctx.now()+600000);
}
export async function countryConsentDecision(ctx,id,s) {
 const row=await one(ctx,'SELECT payload FROM auth_challenges WHERE id=? AND purpose=? AND person_id=? AND binding_hash=? AND expires_at>?',id,CONSENT,s.person_id,s.id,ctx.now());
 const saved=row?JSON.parse(row.payload):null;
 const sameCountry=saved&&saved.country===(ctx.requestCountry??null);
 const decision=await countryDecision(ctx,s,sameCountry?saved.login:null);
 if(decision.detail&&!sameCountry){
  decision.result='restart_required';
  decision.detail.result=decision.result;
 }
 return decision;
}
