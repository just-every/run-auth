import {brandingFor} from './branding.mjs';
import {desktopSession} from './authorization-login.mjs';
import {enrollmentGuard as temporaryEnrollmentGuard,completeEnrollment as completeTemporaryEnrollment} from './temporary-passes/enrollment.mjs';
import {enrollmentGuard,completeEnrollment} from './recovery-cases/index.mjs';
import {notifySecurity,notificationApp} from './notifications/index.mjs';
import {syncObligations} from './obligations/sources.mjs';
import {requirePolicy,upstreamProof} from './domain-policy.mjs';
import {freshLocalEmail,requireLocalEmail,authority,requireAuthority} from './local-email.mjs';
import {pendingAuthorizationLogin} from './authorization-login.mjs';
import {prepareSession} from './session-write.mjs';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import {utf8,b64,unb64,random,hash,binding,bindingName,cookie,challenge,consumeChallenge,requireSession,session,sessionById,one,all,run,json,fail,createSession,EMAIL_MAX_AGE,audit,returnPath} from './core.mjs';
import {sendProof} from './email.mjs';
async function enrollmentSession(ctx,request) {
 const s=await session(ctx,request);
 if(!s) fail('sign_in_required',401);
 const existing=await one(ctx,'SELECT id FROM auth_passkeys WHERE person_id=? LIMIT 1',s.person_id);
 const methods=JSON.parse(s.amr);
 if(!methods.includes('hwk')) {
  if(existing) fail('passkey_required',403);
  if(!methods.includes('email')) fail('email_proof_required',403);
 }
 requireLocalEmail(ctx,s);
 await temporaryEnrollmentGuard(ctx,s);
 await enrollmentGuard(ctx,s);
 return s;
}
export async function registrationOptions(ctx,request) {
 const s=await enrollmentSession(ctx,request), raw=random();
 const options=await generateRegistrationOptions({rpName:brandingFor(ctx.organizationId).name,rpID:new URL(ctx.origin).hostname,userID:utf8.encode(s.person_id),userName:s.email,userDisplayName:s.display_name,supportedAlgorithmIDs:[-7,-257],attestationType:'none',authenticatorSelection:{residentKey:'required',userVerification:'required'},excludeCredentials:(await all(ctx,'SELECT id,transports FROM auth_passkeys WHERE person_id=?',s.person_id)).map(p=>({id:p.id,transports:JSON.parse(p.transports)}))});
 // The challenge belongs to this session and its authority snapshot; it is stored
 // only while that authority and its fresh local proof hold.
 const guard=await temporaryEnrollmentGuard(ctx,s)??await enrollmentGuard(ctx,s)??authority(ctx,s),token=await challenge(ctx,'register',s.person_id,await hash(raw),{challenge:options.challenge,sessionId:s.id,amr:s.amr,personVersion:s.person_version},600000,guard);
 if(!token){await requireAuthority(ctx,s,guard);fail('session_authority_changed',403);}
 return json({options,transaction:token},200,{'set-cookie':cookie(ctx,bindingName(ctx),raw,600)});
}
export async function registrationVerify(ctx,request,data) {
 const s=await enrollmentSession(ctx,request);
 const tx=await consumeChallenge(ctx,data.transaction,'register',await binding(ctx,request)); if(tx.person_id!==s.person_id) fail('account_mismatch');
 if(tx.payload.sessionId!==s.id||tx.payload.amr!==s.amr||tx.payload.personVersion!==s.person_version) fail('enrollment_session_changed',403);
 let checked; try { checked=await verifyRegistrationResponse({response:data.response,expectedChallenge:tx.payload.challenge,expectedOrigin:ctx.origin,expectedRPID:new URL(ctx.origin).hostname,requireUserVerification:true,supportedAlgorithmIDs:[-7,-257]}); } catch {fail('invalid_passkey');}
 if(!checked.verified || !checked.registrationInfo) fail('invalid_passkey');
 const c=checked.registrationInfo.credential;
 const established=await prepareSession(ctx,s.person_id,s.upstream_proof_id?['oidc','hwk']:['hwk'],s.upstream_proof_id,{localEmailVerifiedAt:s.local_email_verified_at,sourceSession:s,enrollment:true,passkeyVerifiedAt:ctx.now(),guard:await temporaryEnrollmentGuard(ctx,s)??await enrollmentGuard(ctx,s)??authority(ctx,s)});
 const response=json({ok:true},200,{'set-cookie':established.header});
 // D1 commits this batch together or rolls it all back. Both dependent inserts
 // select the new session, which exists only while the issuing session keeps its
 // authority and fresh local proof: a refused gate creates neither credential nor audit.
 const [inserted]=await ctx.db.batch([
  established.statement,
  ...established.passkeyProofs,
  ...(JSON.parse(s.amr).includes('recovery_code')?[ctx.db.prepare('UPDATE auth_sessions SET revoked_at=? WHERE id=? AND EXISTS(SELECT 1 FROM auth_sessions WHERE id=?)').bind(established.now,s.id,established.id)]:[]),
  ...completeEnrollment(ctx,s,established.id),
  ...completeTemporaryEnrollment(ctx,s,established.id),
  ctx.db.prepare('INSERT INTO auth_passkeys(id,person_id,public_key,counter,transports,created_at) SELECT ?,person_id,?,?,?,? FROM auth_sessions WHERE id=?').bind(c.id,b64(c.publicKey),c.counter,JSON.stringify(c.transports||[]),established.now,established.id),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT person_id,'passkey_registered',?,? FROM auth_sessions WHERE id=?").bind(c.id,established.now,established.id),
 ]);
 if(!inserted.meta.changes)fail('session_authority_changed',403);
 await notifySecurity(ctx,{personId:s.person_id,event:'factor_enrolled',sourceId:c.id,request,factor:'Passkey'});
 await syncObligations(ctx);
 return response;
}
export async function authenticationOptions(ctx,request,data={}) {
 const current=await session(ctx,request);
 const returnTo=returnPath(data.returnTo),login=await pendingAuthorizationLogin(ctx,request,returnTo);
 const countryStepUp=login?.countryStepUp;
 const stepUp=data.desktopStepUp===true;
 if(stepUp&&!desktopSession(current))fail('step_up_session_required',403);
 const credentials=stepUp?await all(ctx,'SELECT id,transports FROM auth_passkeys WHERE person_id=?',current.person_id):null;
 if(credentials&&!credentials.length)fail('step_up_passkey_unavailable',403);
 const raw=random(),options=await passkeyAuthenticationOptions(ctx,credentials);
 const token=await challenge(ctx,'authenticate',countryStepUp?.personId??(stepUp?current.person_id:null),await hash(raw),{challenge:options.challenge,returnTo,upstreamProofId:current?.upstream_proof_id||null,localEmailSessionId:freshLocalEmail(ctx,current)?current.id:null,
  desktopSessionId:stepUp?current.id:null,
  ...(countryStepUp?{countryStepUp:{...countryStepUp,expiresAt:login.expiresAt}}:{})});
 return json({options,transaction:token},200,{'set-cookie':cookie(ctx,bindingName(ctx),raw,600)});
}
export function passkeyAuthenticationOptions(ctx,credentials=null) {
 return generateAuthenticationOptions({rpID:new URL(ctx.origin).hostname,userVerification:'required',
  ...(credentials?{allowCredentials:credentials.map(key=>({id:key.id,transports:JSON.parse(key.transports)}))}:{})});
}
export async function verifyPasskeyAssertion(ctx,expectedChallenge,response,personId=null) {
 const id=typeof response?.id==='string'?response.id:'';
 const key=await one(ctx,'SELECT * FROM auth_passkeys WHERE id=? AND (? IS NULL OR person_id=?)',id,personId,personId);
 if(!key)fail('invalid_passkey');
 let checked; try {checked=await verifyAuthenticationResponse({response,expectedChallenge,expectedOrigin:ctx.origin,expectedRPID:new URL(ctx.origin).hostname,requireUserVerification:true,credential:{id:key.id,publicKey:unb64(key.public_key),counter:key.counter,transports:JSON.parse(key.transports)}});} catch{fail('invalid_passkey');}
 if(!checked.verified) fail('invalid_passkey');
 return {key,counter:checked.authenticationInfo.newCounter};
}
export async function authenticationVerify(ctx,request,data) {
 const bound=await binding(ctx,request),tx=await consumeChallenge(ctx,data.transaction,'authenticate',bound);
 const desktop=tx.payload.desktopSessionId?await session(ctx,request):null;
 if(tx.payload.desktopSessionId&&desktop?.id!==tx.payload.desktopSessionId)fail('invalid_passkey');
 const {key,counter}=await verifyPasskeyAssertion(ctx,tx.payload.challenge,data.response,desktop?tx.person_id:null);
 const risk=tx.payload.countryStepUp;
 if(risk&&(risk.personId!==key.person_id||risk.country!==(ctx.requestCountry??null)||risk.expiresAt<=ctx.now()))fail('country_passkey_context_changed',403);
 const person=await one(ctx,"SELECT * FROM oa_operators WHERE id=? AND status='active'",key.person_id);if(!person)fail('account_unavailable',403);
 await requirePolicy(ctx,person,tx.payload.upstreamProofId);
 if(tx.payload.upstreamProofId&&!await upstreamProof(ctx,person.id,tx.payload.upstreamProofId))fail('upstream_proof_expired',403);
 const result=await run(ctx,'UPDATE auth_passkeys SET counter=?,last_used_at=? WHERE id=? AND counter=?',counter,ctx.now(),key.id,key.counter); if(!result.meta.changes) fail('passkey_changed');
 const proof=await one(ctx,'SELECT verified_at FROM auth_emails WHERE person_id=?',person.id);
 const countryProof=risk?{id:risk.proofId,expiresAt:risk.expiresAt,verifiedAt:ctx.now()}:null;
 if(!proof || ctx.now()-proof.verified_at>=EMAIL_MAX_AGE){
  await sendProof(ctx,person,bound,tx.payload.upstreamProofId?['oidc','hwk','email']:['hwk','email'],tx.payload.returnTo,tx.payload.upstreamProofId,{countryProof,report:Boolean(countryProof)});
  return json({reproof:true},202);
 }
 const emailSession=await sessionById(ctx,request,tx.payload.localEmailSessionId);
 const localEmailVerifiedAt=emailSession?.person_id===person.id&&freshLocalEmail(ctx,emailSession)?emailSession.local_email_verified_at:null;
 const methods=desktop?['kerberos','hwk']:tx.payload.upstreamProofId?['oidc','hwk']:['hwk'];
 const s=await createSession(ctx,person.id,methods,tx.payload.upstreamProofId,{request,app:await notificationApp(ctx,tx.payload.returnTo,request),localEmailVerifiedAt,sourceSession:desktop??(localEmailVerifiedAt?emailSession:null),personVersion:person.version,passkeyVerifiedAt:ctx.now(),countryProof});await audit(ctx,person.id,'passkey_authenticated');const response=json({ok:true,returnTo:returnPath(tx.payload.returnTo)},200,{'set-cookie':s.header});if(s.deviceHeader)response.headers.append('set-cookie',s.deviceHeader);return response;
}
