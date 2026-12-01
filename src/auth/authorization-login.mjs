import {scopedCookieName,random,hash,cookies,cookie,challenge,consumeChallenge,one,fail} from './core.mjs';

const LOGIN_SECONDS=900;
const loginCookie=ctx=>scopedCookieName(ctx,ctx.local?'auth_oidc_login':'__Host-auth_oidc_login');

// The original request stays server-side. A return URL alone cannot waive
// prompt=login or max_age=0, and email/passkey binding cookies remain independent.
export async function beginAuthorizationLogin(ctx,request,previousSession,reauthenticate=false,{countryStepUp=null,passkeyPersonId=null}={}) {
 const browser=random(),url=new URL(request.url),startedAt=ctx.now();
 const transaction=await challenge(ctx,'authorize-login',countryStepUp?.personId??passkeyPersonId,await hash(browser),{
  path:url.pathname+url.search,previousSessionId:previousSession?.id||null,startedAt,reauthenticate,passkeyPersonId,
  ...(countryStepUp?{countryStepUp:{...countryStepUp,proofId:random()},expiresAt:startedAt+LOGIN_SECONDS*1000}:{}),
 },LOGIN_SECONDS*1000);
 const returnTo=`/oidc/authorize/resume?transaction=${encodeURIComponent(transaction)}`;
 return new Response(null,{status:303,headers:{
  location:authorizationSignIn(returnTo,{countryStepUp,passkeyPersonId,reauthenticate}),
  'set-cookie':cookie(ctx,loginCookie(ctx),browser,LOGIN_SECONDS),
  'cache-control':'no-store','referrer-policy':'no-referrer',
 }});
}

// Upstream SSO alone need not involve active user authentication. Its admission
// completes a local email proof for a pending forced-reauthentication request.
export async function pendingAuthorizationLogin(ctx,request,returnTo) {
 if(typeof returnTo!=='string')return null;
 const url=new URL(returnTo,ctx.origin),browser=cookies(request)[loginCookie(ctx)],transaction=url.searchParams.get('transaction');
 if(url.origin!==ctx.origin||url.pathname!=='/oidc/authorize/resume'||!browser||!transaction)return null;
 const row=await one(ctx,'SELECT payload FROM auth_challenges WHERE id=? AND purpose=? AND binding_hash=? AND expires_at>?',await hash(transaction),'authorize-login',await hash(browser),ctx.now());
 return row?JSON.parse(row.payload):null;
}

export async function authorizationLogin(ctx,request) {
 const browser=cookies(request)[loginCookie(ctx)];
 const proof=await consumeChallenge(ctx,new URL(request.url).searchParams.get('transaction'),'authorize-login',browser?await hash(browser):null);
 const url=new URL(proof.payload.path,ctx.origin);
 if(url.origin!==ctx.origin||url.pathname!=='/oidc/authorize')fail('invalid_challenge');
 return {request:new Request(url,{headers:request.headers}),proof:proof.payload};
}

export const completedAuthorizationLogin=ctx=>cookie(ctx,loginCookie(ctx),'',0);

// The passkey created a new session. Let that same browser pair its device,
// then resume the same authorization with the original, still-bound proof.
export async function continueAfterDevice(ctx,s,login) {
 const remaining=login.expiresAt-ctx.now();
 if(remaining<=0)fail('invalid_challenge');
 const browser=random();
 const transaction=await challenge(ctx,'authorize-login',s.person_id,await hash(browser),{...login,deviceSessionId:s.id},remaining);
 const continuation='/oidc/authorize/resume?transaction='+encodeURIComponent(transaction);
 return new Response(null,{status:303,headers:{
  location:'/app/methods?deviceTrust=required&continueApp='+encodeURIComponent(continuation),
  'set-cookie':cookie(ctx,loginCookie(ctx),browser,Math.ceil(remaining/1000)),
  'cache-control':'no-store','referrer-policy':'no-referrer',
 }});
}

export function authorizationSignIn(returnTo,{countryStepUp,passkeyPersonId,reauthenticate}) {
 const mode=countryStepUp?'stepup=country&':passkeyPersonId?'stepup=passkey&':reauthenticate?'reauth=1&':'';
 return `/signin?${mode}returnTo=${encodeURIComponent(returnTo)}`;
}

export const desktopSession=s=>Boolean(s&&JSON.parse(s.amr).includes('kerberos'));
export const activeSignIn=s=>JSON.parse(s.amr).some(method=>['email','hwk','pwd'].includes(method));
export const matchesPasskeyStepUp=(s,personId)=>s?.person_id===personId&&JSON.parse(s.amr).includes('hwk');
