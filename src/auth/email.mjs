import {brandingFor} from './branding.mjs';
import {escapeHtml} from '../modules/operator-auth/http.mjs';
import {notificationApp} from './notifications/index.mjs';
import {syncObligations} from './obligations/sources.mjs';
import {invitationAdmitted} from './tenancy/routes.mjs';
import {invokeHooks} from './hooks/index.mjs';
import {permitsSession,requirePolicy,upstreamProof} from './domain-policy.mjs';
import {framedPage,FRAME_SOURCES} from './page-frame.mjs';
import {signInLanguage} from './display-language.mjs';
import displayCopy from '../ui/display-copy.json' with {type:'json'};
import {emit} from './events/store.mjs';
import {evaluatePerson} from './workforce/people/evaluate.mjs';
import {pendingAuthorizationLogin} from './authorization-login.mjs';
import {genericClient} from './oidc-apps/clients.mjs';
import {email,hash,random,binding,bindingName,cookie,challenge,consumeChallenge,one,run,limitState,json,createSession,audit,fail,AuthError,returnPath,session,sessionById} from './core.mjs';
export async function sendProof(ctx, person, bindingHash, amr = ['email'], returnTo = '/app/account', upstreamProofId = null, {hardwareSessionId=null,report=false,enrollmentSessionId=null,countryProof=null}={}) {
 await requirePolicy(ctx,person,upstreamProofId);
 if(upstreamProofId&&!await upstreamProof(ctx,person.id,upstreamProofId))fail('upstream_proof_expired',403);
 const allowance=await limitState(ctx,`proof-mail:${person.id}`,5,3600000);
 if(!allowance.allowed){if(report)throw mailLimited(allowance.retryAfter);return false;}
 const token = await challenge(ctx,'email',person.id,bindingHash,{amr,upstreamProofId,hardwareSessionId,enrollmentSessionId,personVersion:person.version,returnTo:returnPath(returnTo),...(countryProof?{countryProof}:{})},900000);
 const link = `${ctx.origin}${ctx.basePath??''}/auth/identity/email/confirm?token=${encodeURIComponent(token)}`;
 if (!ctx.mail) fail('mail_not_configured',503);
 const branding=brandingFor(ctx.organizationId);
 await ctx.mail({to:person.email,subject:`Your ${branding.name} sign-in link`,text:`Confirm your email in the browser where you requested this link: ${link}`,html:`<p>Confirm your email in the browser where you requested this link:</p><p><a href="${link}">Continue to ${escapeHtml(branding.name)}</a></p>`});
}
function mailLimited(seconds) {
 return Object.assign(new AuthError('email_rate_limited',429),{retryAfter:seconds});
}
async function startProof(ctx, request, data, address, bound, report = false) {
 let person=await one(ctx,"SELECT * FROM oa_operators WHERE email=? AND status IN ('active','invited')",address);
 if(!person && await permitsSession(ctx,{email:address,role:'member'}) && await one(ctx,'SELECT domain FROM auth_domains WHERE domain=?',address.split('@')[1])) {
  let extension;
  try{extension=await invokeHooks(ctx,'registration',{email:address,name:address});}catch(error){if(error instanceof AuthError)return;throw error;}
  if(!await permitsSession(ctx,{email:address,role:'member'}))return;
  await run(ctx,"INSERT OR IGNORE INTO oa_operators(id,email,display_name,role,status,version,created_at) SELECT ?,?,?,'member','invited',1,? WHERE EXISTS(SELECT 1 FROM auth_domains WHERE domain=?) AND NOT EXISTS(SELECT 1 FROM oa_domain_rules WHERE domain=?)",random(),address,extension.profile?.name??address,ctx.now(),address.split('@')[1],address.split('@')[1]);
  person=await one(ctx,'SELECT * FROM oa_operators WHERE email=?',address);
 }
 const current=await session(ctx,request),tap=current?.person_id===person?.id&&JSON.parse(current.amr).includes('tap')?current:null;
 if(person?.status==='inactive')return;
 if(person&&!tap&&await one(ctx,`SELECT 1 FROM auth_onboarding WHERE person_id=? AND (rescinded_at IS NOT NULL OR (personal_verified_at IS NULL AND NOT EXISTS(SELECT 1 FROM auth_passkeys k JOIN auth_emails e ON e.person_id=k.person_id WHERE k.person_id=auth_onboarding.person_id AND e.proof_kind='work')))`,person.id))return;
 if(!person||!await invitationAdmitted(ctx,person)){if(report)fail('account_unavailable',403);return;}
 if(person.status==='invited')await syncObligations(ctx);
 const proofId=current?.person_id===person.id&&await upstreamProof(ctx,person.id,current.upstream_proof_id)?current.upstream_proof_id:null;
 const hardwareId=current?.person_id===person.id&&JSON.parse(current.amr).includes('hwk')?current.id:null;
 if(await permitsSession(ctx,person,proofId))try {await sendProof(ctx,person,bound,tap?['tap','onboarding','email']:proofId?['oidc','email']:['email'],data.returnTo,proofId,{hardwareSessionId:hardwareId,report,enrollmentSessionId:tap?.id});}
 catch(error) {
  if(error instanceof AuthError&&error.message==='email_rate_limited'){if(report)throw error;return;}
  await audit(ctx,null,'email_delivery_failed',person.id);
  if(report)fail('email_delivery_failed',503);
 }
}
export async function requestEmail(ctx, request, data) {
 if (ctx.mailProvider==='none')fail('mail_off',503);
 const address=email(data.email), raw=random(), bound=await hash(raw);
 const ip=ctx.abuseSource??'unavailable';
 const current=await session(ctx,request),ownAddress=current&&address===current.email;
 const ipLimit=await limitState(ctx,`mail-ip:${await hash(ip)}`,20,3600000);
 const addressLimit=await limitState(ctx,`mail-address:${await hash(address || '')}`,5,3600000);
 if(ownAddress) {
  if(!ipLimit.allowed||!addressLimit.allowed) {
   const proofLimit=await one(ctx,'SELECT count,expires_at FROM auth_limits WHERE bucket=?',`proof-mail:${current.person_id}`);
   const proofWait=proofLimit?.count>=5&&proofLimit.expires_at>ctx.now()?Math.ceil((proofLimit.expires_at-ctx.now())/1000):0;
   throw mailLimited(Math.max(!ipLimit.allowed?ipLimit.retryAfter:0,!addressLimit.allowed?addressLimit.retryAfter:0,proofWait));
  }
  await startProof(ctx,request,data,address,bound,true);
 } else if(address&&ipLimit.allowed&&addressLimit.allowed) {
  // Only an existing session requesting its own address receives delivery details.
  // Every other address keeps the same answer before lookup and delivery finish.
  ctx.waitUntil(startProof(ctx,request,data,address,bound).catch(()=>audit(ctx,null,'email_delivery_failed')));
 }
 return json({message:'If this address can sign in, a link has been sent.'},202,{'set-cookie':cookie(ctx,bindingName(ctx),raw,900)});
}
export async function confirmEmail(ctx,request,data) {
 const proof=await consumeChallenge(ctx,data.token,'email',await binding(ctx,request));
 const person=await one(ctx,'SELECT * FROM oa_operators WHERE id=?',proof.person_id);
 if(!person||!await invitationAdmitted(ctx,person)||person.version!==proof.payload.personVersion)fail('email_proof_stale');
 await requirePolicy(ctx,person,proof.payload.upstreamProofId);
 if(proof.payload.upstreamProofId&&!await upstreamProof(ctx,person.id,proof.payload.upstreamProofId))fail('upstream_proof_expired',403);
 // The browser challenge refers to existing authority, never a caller's method label.
 const enrollment=await sessionById(ctx,request,proof.payload.enrollmentSessionId);
 if(proof.payload.enrollmentSessionId&&(!enrollment||enrollment.person_id!==person.id||!JSON.parse(enrollment.amr).includes('tap')||(await session(ctx,request))?.id!==enrollment.id))fail('temporary_pass_unavailable',403);
 const hardware=await sessionById(ctx,request,proof.payload.hardwareSessionId);
 if(proof.payload.hardwareSessionId&&(!hardware||hardware.person_id!==person.id||!JSON.parse(hardware.amr).includes('hwk')))fail('passkey_session_expired',403);
 const countryProof=proof.payload.countryProof;
 const login=countryProof&&await pendingAuthorizationLogin(ctx,request,proof.payload.returnTo);
 const stepUp=login?.countryStepUp;
 const continuesCountryProof=stepUp?.proofId===countryProof?.id&&stepUp?.personId===person.id&&stepUp.country===(ctx.requestCountry??null)&&countryProof.expiresAt>ctx.now();
 // Only the browser proof issued for this exact invitation can retire
 // archived hardware and remove the hold. Cancellation advances the version.
 const invited=person.status==='invited',version=person.version+(invited?1:0);
 const accepting="SELECT id FROM oa_operators WHERE id=? AND version=? AND status='invited'";
 const writes=await ctx.db.batch([
  ...invited?[
   ctx.db.prepare(`DELETE FROM auth_passkeys WHERE person_id IN (${accepting})
    AND EXISTS(SELECT 1 FROM oa_invitation_cancellations WHERE operator_id=?)`).bind(person.id,person.version,person.id),
   ctx.db.prepare(`DELETE FROM oa_invitation_cancellations WHERE operator_id IN (${accepting})`).bind(person.id,person.version),
   ctx.db.prepare(`UPDATE oa_operators SET status='active' WHERE id IN (${accepting})`).bind(person.id,person.version),
  ]:[],
  ctx.db.prepare(`INSERT INTO auth_emails(person_id,verified_at,proof_kind)
   SELECT id,?,'work' FROM oa_operators WHERE id=? AND status='active' AND version=?
   ON CONFLICT(person_id) DO UPDATE SET verified_at=excluded.verified_at,proof_kind='work'`).bind(ctx.now(),person.id,version),
 ]);
 if(!writes.at(-1).meta.changes)fail('email_proof_stale');
 const s=await createSession(ctx,proof.person_id,[...proof.payload.amr,...(hardware?['hwk']:[])],proof.payload.upstreamProofId,{request,app:await notificationApp(ctx,proof.payload.returnTo,request),localEmailVerifiedAt:ctx.now(),expiresAt:(hardware??enrollment)?.expires_at,sourceSession:hardware??enrollment,personVersion:version,passkeyVerifiedAt:countryProof?.verifiedAt??null,countryProof:continuesCountryProof?countryProof:null});
 await syncObligations(ctx);
 await audit(ctx,proof.person_id,'email_confirmed');
 if(person.status==='invited'){await emit(ctx,'person.activated',{type:'person',id:person.id,email:person.email},{method:'email'});await evaluatePerson(ctx,person.id);}
 const returnTo=returnPath(proof.payload.returnTo);
 const headers=new Headers({'set-cookie':s.header,'cache-control':'no-store'});if(s.deviceHeader)headers.append('set-cookie',s.deviceHeader);
 if((request.headers.get('content-type')||'').startsWith('application/x-www-form-urlencoded')){headers.set('location',returnTo);return new Response(null,{status:303,headers});}
 const response=json({ok:true,returnTo});for(const value of headers.getSetCookie())response.headers.append('set-cookie',value);return response;
}
// Confirming continues a pending app sign-in by redirect: browsers hold a form's
// whole redirect chain to its form-action, so that one app's origin is allowed too.
async function continuingClient(ctx,token) {
 const proof=token&&await one(ctx,'SELECT payload FROM auth_challenges WHERE id=? AND purpose=? AND expires_at>?',await hash(token),'email',ctx.now());
 const next=proof&&new URL(JSON.parse(proof.payload).returnTo,ctx.origin),transaction=next?.pathname==='/oidc/authorize/resume'&&next.searchParams.get('transaction');
 const login=transaction&&await one(ctx,'SELECT payload FROM auth_challenges WHERE id=? AND purpose=? AND expires_at>?',await hash(transaction),'authorize-login',ctx.now());
 if(!login)return null;
 const authorize=new URL(JSON.parse(login.payload).path,ctx.origin).searchParams;
 const clientId=authorize.get('client_id'),redirectUri=authorize.get('redirect_uri');
 const generic=await genericClient(ctx,clientId);
 if(generic) {
  if(!generic.redirectUris.includes(redirectUri))return null;
  const callback=new URL(redirectUri);
  return callback.origin==='null'?callback.protocol:callback.origin;
 }
 const client=clientId&&await one(ctx,'SELECT origin FROM auth_clients WHERE id=? AND disabled_at IS NULL',clientId);
 return client?.origin??null;
}
export async function confirmationPage(ctx,request) {
 const app=await continuingClient(ctx,new URL(request.url).searchParams.get('token'));
 const {language}=await signInLanguage(ctx,request),copy=displayCopy[language];
 const brand=brandingFor(ctx.organizationId);
 return new Response(framedPage(copy.emailConfirmTitle.replace('Auth',()=>escapeHtml(brand.name)),`<h1>${copy.emailConfirmHeading}</h1><form method="post"><button class="primary-button">${copy.continueAuth.replace('Auth',()=>escapeHtml(brand.name))}</button></form>`,language,brand),{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'strict-origin','content-security-policy':`default-src 'none'; ${FRAME_SOURCES}; form-action 'self'${app?' '+app:''}; frame-ancestors 'none'; base-uri 'none'`}});
}

export async function confirmationError(ctx,request,error) {
 const {language}=await signInLanguage(ctx,request),copy=displayCopy[language];
 const message=error.message==='invalid_challenge'?copy.invalidEmailLink:copy.emailError;
 return new Response(framedPage(copy.emailErrorTitle,`<h1>${copy.emailErrorTitle}</h1><p role="alert">${message}</p><a class="primary-button" href="${ctx.basePath??''}/signin">${copy.newEmailLink}</a>`,language,brandingFor(ctx.organizationId)),{status:error.status,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer','content-security-policy':`default-src 'none'; ${FRAME_SOURCES}; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`}});
}
