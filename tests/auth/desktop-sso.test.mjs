import {test} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createServer,request} from 'node:http';
import {createHash,randomBytes} from 'node:crypto';
import {deflateRawSync} from 'node:zlib';
import {createLocalJWKSet,jwtVerify} from 'jose';
import {kerberosHandler} from '../../connectors/kerberos/server.mjs';
import {DESKTOP_PATH} from '../../src/auth/federation/desktop-protocol.mjs';
import {connectorHost,kerberosRealm,realm} from './kerberos-realm.mjs';
import {cookieOf,emailSession,openRuntime} from './runtime.mjs';
import {passkeyPerson} from './agents-helpers.mjs';

test('the private connector trades real SPNEGO for one browser-bound Auth sign-in',async t=>{
 const kdc=await kerberosRealm(t);
 const runtime=await openRuntime();t.after(()=>runtime.close());
 runtime.local=true;runtime.origin='http://localhost:8776';runtime.now=Date.now();
 const member=await passkeyPerson(runtime,'ada','ada@example.com','member');
 const owner=await passkeyPerson(runtime,'owner','owner@example.com','owner');
 await runtime.person('suspended','suspended@example.com');await emailSession(runtime,'suspended@example.com');
 const server=createServer();server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 const connectorOrigin=`http://${connectorHost}:${server.address().port}`;
 const desktopSso={organizationId:'root',connectorOrigin,key:randomBytes(32).toString('base64url'),realm,
  principals:{[`ada@${realm}`]:'ada',[`suspended@${realm}`]:'suspended'}};
 const call=(path,options)=>{runtime.now=Date.now();return runtime.call(path,{desktopSso,...options});};
 const post=(path,data,cookie)=>call(path,{method:'POST',data,cookie});
 server.on('request',kerberosHandler({...desktopSso,issuer:runtime.origin,helper:kdc.helper,local:true}));
 const start=(returnTo='/app',extra={})=>call(`${DESKTOP_PATH}/start`,{method:'POST',form:{returnTo},...extra});
 assert.equal((await start('/app',{headers:{origin:'https://other.example.com'}})).status,403);
 const employer=await post('/api/auth/organizations/create',{name:'Isolated employer'},owner.cookie);
 assert.equal(employer.status,201);
 const {id:organizationId}=await employer.json();
 const isolated=`/org/${organizationId}${DESKTOP_PATH}`;
 for(const configuration of [desktopSso,{...desktopSso,organizationId}]) {
  assert.equal((await call(isolated+'/start',{method:'POST',form:{returnTo:'/app'},desktopSso:configuration})).status,404);
  assert.equal((await call(isolated+'/return',{desktopSso:configuration})).status,404);
  assert.equal((await call(isolated+'/complete',{method:'POST',data:{},desktopSso:configuration})).status,404);
 }
 assert.equal((await start('/app',{desktopSso:{...desktopSso,organizationId}})).status,404);
 const negotiate=async(user,returnTo)=>{
  const started=await start(returnTo);assert.equal(started.status,303);
  const callback=await kdc.negotiate(new URL(started.headers.get('location')),user);
  assert.equal(callback.pathname,`${DESKTOP_PATH}/return`);assert.equal(callback.search,'');
  return {proof:callback.hash.slice(1),cookie:cookieOf(started)};
 };
 const complete=(proof,cookie)=>post(`${DESKTOP_PATH}/complete`,{proof},cookie);
 const destination=async response=>(await response.json()).returnTo;
 const fallback=await start('/app/apps');
 const connectorUrl=new URL(fallback.headers.get('location'));
 const challenge=await new Promise((resolve,reject)=>{
  request({hostname:'127.0.0.1',port:connectorUrl.port,path:connectorUrl.pathname+connectorUrl.search,headers:{host:connectorUrl.host}},resolve).on('error',reject).end();
 });
 assert.equal(challenge.statusCode,401);
 assert.equal(challenge.headers['www-authenticate'],'Negotiate');
 let refusedPage='';
 for await(const chunk of challenge)refusedPage+=chunk;
 const cancelLink=new URL(refusedPage.match(/href="([^"]+)"/)[1]);
 assert.equal(cancelLink.origin,runtime.origin);
 const cancel=new URLSearchParams(cancelLink.hash.slice(1)).get('unavailable');
 assert.ok(cancel);
 assert.equal(await destination(await post(`${DESKTOP_PATH}/complete`,{cancel},cookieOf(fallback))),'/signin?desktop=unavailable&returnTo=%2Fapp%2Fapps');
 const accepted=async()=>{
  const {proof,cookie}=await negotiate('ada');
  assert.equal(await destination(await complete(proof,cookieOf(await start()))),'/signin?desktop=unavailable');
  const results=await Promise.all([complete(proof,cookie),complete(proof,cookie)]);
  const destinations=await Promise.all(results.map(destination));
  const winner=results[destinations.indexOf('/app')];
  assert.deepEqual(destinations.sort(),['/app','/signin?desktop=unavailable']);
  const session=winner.headers.getSetCookie().find(value=>value.startsWith('auth_session='))?.split(';')[0];
  assert.ok(session,'the bound browser receives an Auth session');
  return session;
 };
 const session=await accepted();
 const identity=(await (await call('/api/auth/me',{cookie:session})).json()).user;
 assert.equal(identity.id,'ada');assert.deepEqual(identity.amr,['dev','kerberos']);
 // A relying party can exchange the Kerberos session's authorization code for a signed identity.
 const redirectUri='https://intranet.example.com/callback';
 const registration=await post('/api/auth/oidc-apps/create',{name:'Intranet',authMethod:'none',redirectUris:redirectUri},owner.cookie);
 assert.equal(registration.status,201);
 const app=await registration.json();
 assert.equal((await post('/api/auth/company-apps/assign',{appId:app.id,principalType:'person',principalId:'ada'},owner.cookie)).status,200);
 const jwks=await (await call('/oidc/jwks')).json();
 // The fixture pre-ages the public keys instead of waiting out the JWKS cache window.
 await runtime.db.prepare('UPDATE auth_signing_keys SET use_after=?').bind(runtime.now-1).run();
 const verifier=randomBytes(32).toString('base64url');
 const authorization=await call('/oidc/authorize?'+new URLSearchParams({client_id:app.clientId,redirect_uri:redirectUri,response_type:'code',
  scope:'openid email',code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')}),{cookie:session});
 assert.equal(authorization.status,302);
 const code=new URL(authorization.headers.get('location')).searchParams.get('code');
 assert.ok(code,'the assigned client receives a code');
 const exchanged=await call('/oidc/token',{method:'POST',form:{client_id:app.clientId,redirect_uri:redirectUri,grant_type:'authorization_code',code,code_verifier:verifier}});
 assert.equal(exchanged.status,200);
 const {id_token}=await exchanged.json();
 const {payload}=await jwtVerify(id_token,createLocalJWKSet(jwks),{issuer:runtime.origin,audience:app.clientId});
 assert.equal(payload.email,'ada@example.com');assert.deepEqual(payload.amr,['dev','kerberos']);
 for(const user of ['unmapped','suspended']) {
  const attempt=await negotiate(user);
  if(user==='suspended')assert.equal((await post('/api/auth/people/suspend',{id:user},owner.cookie)).status,200);
  const denied=await complete(attempt.proof,attempt.cookie);
  assert.equal(new URL(await destination(denied),runtime.origin).searchParams.get('desktop'),'unavailable');
  assert.ok(denied.headers.getSetCookie().every(value=>!value.startsWith('auth_session=')));
 }
 const external=await negotiate('ada','/path/..//other.example.com');
 assert.equal(await destination(await complete(external.proof,external.cookie)),'/app');
 // SAML keeps its app binding when it asks this same employee for a passkey.
 const created=await post('/api/auth/company-apps/create',{name:'Sensitive SAML app',entityId:'https://saml.example.test',
  acsUrl:'https://saml.example.test/acs',idpInitiated:true},owner.cookie);
 assert.equal(created.status,201);
 const saml=await created.json();
 assert.equal((await post('/api/auth/company-apps/assign',{appId:saml.id,principalType:'person',principalId:'ada'},owner.cookie)).status,200);
 const xml=`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_force" Version="2.0" IssueInstant="${new Date().toISOString()}" ForceAuthn="true"><saml:Issuer>https://saml.example.test</saml:Issuer></samlp:AuthnRequest>`;
 const forced=await call('/saml/sso?'+new URLSearchParams({SAMLRequest:deflateRawSync(xml).toString('base64')}));
 const forcedSignIn=new URL(forced.headers.get('location'),runtime.origin);
 assert.equal(forcedSignIn.searchParams.get('reauth'),'1');
 const continued=await call(forcedSignIn.searchParams.get('returnTo'),{cookie:`${await accepted()}; ${cookieOf(forced)}`});
 assert.equal(continued.status,303);
 assert.equal(new URL(continued.headers.get('location'),runtime.origin).searchParams.get('reauth'),'1');
 assert.equal((await post('/api/auth/factors/policy',{appId:saml.id,method:'passkey',maxAgeSeconds:300},owner.cookie)).status,200);
 const launch=()=>call(`/saml/launch/${saml.id}`,{cookie:session});
 const stepup=await launch(),location=new URL(stepup.headers.get('location'),runtime.origin),resume=location.searchParams.get('returnTo');
 assert.equal(location.searchParams.get('stepup'),'passkey');
 assert.equal((await call(resume,{cookie:`${owner.cookie}; ${cookieOf(stepup)}`})).status,403);
 const attempt=await launch(),returnTo=new URL(attempt.headers.get('location'),runtime.origin).searchParams.get('returnTo');
 const options=await post('/auth/passkeys/authenticate/options',{returnTo,desktopStepUp:true},session),tx=await options.json();
 assert.deepEqual(tx.options.allowCredentials.map(key=>key.id===member.key.id),[true]);
 const verified=await post('/auth/passkeys/authenticate/verify',{transaction:tx.transaction,response:member.key.authenticate(tx.options)},`${session}; ${cookieOf(options)}`);
 assert.equal(verified.status,200);
 const opened=await call(returnTo,{cookie:`${cookieOf(verified)}; ${cookieOf(attempt)}`});
 assert.equal(opened.status,200);assert.match(await opened.text(),/name="SAMLResponse"/);
});
