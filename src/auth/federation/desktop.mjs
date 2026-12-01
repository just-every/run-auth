import {compactDecrypt} from 'jose';
import {AuthError,audit,challenge,consumeChallenge,cookie,cookies,createSession,fail,hash,json,one,random,returnPath,scopedCookieName} from '../core.mjs';
import {authorizationSignIn,pendingAuthorizationLogin} from '../authorization-login.mjs';
import {notificationApp} from '../notifications/index.mjs';
import {FRAME_SOURCES,framedPage} from '../page-frame.mjs';
import {DESKTOP_ALGORITHMS,DESKTOP_NEGOTIATE,DESKTOP_PATH,DESKTOP_PROOF_AGE,DESKTOP_TYPE,desktopKey,desktopNonce,desktopPrincipal,desktopRealm,desktopUrl} from './desktop-protocol.mjs';

const purpose='desktop-sso';
const lifetime=180_000;
const noStore={'cache-control':'no-store','referrer-policy':'no-referrer'};
const bindingCookie=ctx=>scopedCookieName(ctx,ctx.local?'auth_desktop':'__Host-auth_desktop');
const redirect=(location,headers={})=>new Response(null,{status:303,headers:{...noStore,location,...headers}});

export function desktopConfiguration(ctx) {
 // The Worker binding is installation-owned. An isolated employer must own
 // its own connector credentials and principal mappings.
 if(ctx.organizationId!=='root')return null;
 let config=ctx.desktopSso;
 if(typeof config==='string')try{config=JSON.parse(config);}catch{return null;}
 if(!config||config.organizationId!==ctx.organizationId)return null;
 const url=desktopUrl(config.connectorOrigin,ctx.local),key=desktopKey(config.key);
 if(!url||url.pathname!=='/'||url.hostname===new URL(ctx.origin).hostname||!key||!desktopRealm(config.realm)||
    !config.principals||typeof config.principals!=='object'||Array.isArray(config.principals))return null;
 return {...config,key,connectorOrigin:url.origin};
}

export async function desktopStart(ctx,request,data) {
 const config=desktopConfiguration(ctx);
 if(!config)fail('not_found',404);
 const path=returnPath(typeof data?.returnTo==='string'&&data.returnTo.length<=4096?data.returnTo:undefined);
 const returnTo=path.startsWith('//')||path.startsWith('/org/')?'/app':path;
 const login=await pendingAuthorizationLogin(ctx,request,returnTo);
 if(login?.reauthenticate)return redirect(authorizationSignIn(returnTo,login));
 const browser=random(),state=await challenge(ctx,purpose,null,await hash(browser),{returnTo},lifetime);
 const target=new URL(DESKTOP_NEGOTIATE,config.connectorOrigin);
 target.searchParams.set('state',state);
 return redirect(target.href,{'set-cookie':cookie(ctx,bindingCookie(ctx),browser,lifetime/1000)});
}

export function desktopReturn(ctx) {
 if(!desktopConfiguration(ctx))fail('not_found',404);
 // Read the encrypted proof from the fragment so intermediaries never receive it
 // in the callback URL. The same-origin request carries the binding cookie.
 const body=framedPage('Company desktop sign-in — Auth',`<h1>Finishing company desktop sign-in</h1><form method="post" action="${DESKTOP_PATH}/complete" id="desktop-sso"></form><p><a href="/signin?desktop=unavailable">Return to sign-in</a></p><script src="/auth-assets/desktop-sso.js" defer></script>`);
 return new Response(body,{headers:{...noStore,'referrer-policy':'same-origin','content-type':'text/html; charset=utf-8','x-content-type-options':'nosniff',
  'content-security-policy':`default-src 'none'; ${FRAME_SOURCES}; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`}});
}

async function connectorProof(ctx,config,proof) {
 if(typeof proof!=='string'||proof.length>2048)fail('desktop_proof_invalid',403);
 let claims,header;
 try {
  const result=await compactDecrypt(proof,config.key,{keyManagementAlgorithms:[DESKTOP_ALGORITHMS.alg],contentEncryptionAlgorithms:[DESKTOP_ALGORITHMS.enc]});
  claims=JSON.parse(new TextDecoder().decode(result.plaintext));header=result.protectedHeader;
 } catch {fail('desktop_proof_invalid',403);}
 const now=ctx.now();
 if(header.typ!==DESKTOP_TYPE||claims?.aud!==ctx.issuer||!desktopNonce(claims.state)||!desktopPrincipal(claims.principal,config.realm)||
    !Number.isSafeInteger(claims.iat)||claims.iat>now+10_000||claims.iat<=now-DESKTOP_PROOF_AGE)fail('desktop_proof_invalid',403);
 return claims;
}

function fallbackPath(returnTo) {
 const query=new URLSearchParams({desktop:'unavailable'});
 if(returnTo)query.set('returnTo',returnTo);
 return '/signin?'+query;
}

export async function desktopComplete(ctx,request,data) {
 const config=desktopConfiguration(ctx);
 if(!config)fail('not_found',404);
 let returnTo;
 const browser=cookies(request)[bindingCookie(ctx)],headers={};
 try {
  if(!desktopNonce(browser))fail('desktop_proof_invalid',403);
  const cancelled=desktopNonce(data?.cancel);
  const claims=cancelled?null:await connectorProof(ctx,config,data?.proof);
  const proof=await consumeChallenge(ctx,claims?.state??data.cancel,purpose,await hash(browser));
  headers['set-cookie']=cookie(ctx,bindingCookie(ctx),'',0);
  returnTo=proof.payload.returnTo;
  if(cancelled)return json({returnTo:fallbackPath(returnTo)},200,headers);
  const id=Object.hasOwn(config.principals,claims.principal)?config.principals[claims.principal]:null;
  const person=typeof id==='string'&&id?await one(ctx,"SELECT id,version FROM oa_operators WHERE id=? AND status='active'",id):null;
  if(!person)fail('account_unavailable',403);
  if((await pendingAuthorizationLogin(ctx,request,returnTo))?.reauthenticate)fail('active_authentication_required',403);
  // The native write rechecks the active person's version and existing email
  // proof, and applies the employer's required-provider policy.
  const session=await createSession(ctx,person.id,['kerberos'],null,{personVersion:person.version,request,app:await notificationApp(ctx,returnTo,request)});
  await audit(ctx,person.id,'kerberos_authenticated');
  const response=json({returnTo},200,headers);
  response.headers.append('set-cookie',session.header);
  if(session.deviceHeader)response.headers.append('set-cookie',session.deviceHeader);
  return response;
 } catch(error) {
  if(!(error instanceof AuthError))throw error;
  return json({returnTo:fallbackPath(returnTo)},200,headers);
 }
}
