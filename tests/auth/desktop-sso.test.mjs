import {test} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {randomBytes} from 'node:crypto';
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
 assert.equal((await start('/app',{desktopSso:{...desktopSso,organizationId:'0'.repeat(32)}})).status,404);
 const negotiate=async(user,returnTo)=>{
  const started=await start(returnTo);assert.equal(started.status,303);
  const callback=await kdc.negotiate(new URL(started.headers.get('location')),user);
  assert.equal(callback.pathname,`${DESKTOP_PATH}/return`);assert.equal(callback.search,'');
  return {proof:callback.hash.slice(1),cookie:cookieOf(started)};
 };
 const complete=(proof,cookie)=>post(`${DESKTOP_PATH}/complete`,{proof},cookie);
 const destination=async response=>(await response.json()).returnTo;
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
