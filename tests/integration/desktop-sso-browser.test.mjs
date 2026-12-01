import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {appendFile,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {chromium,expect} from '@playwright/test';
import {kerberosHandler} from '../../connectors/kerberos/server.mjs';
import {connectorHost,kerberosRealm,realm} from '../auth/kerberos-realm.mjs';
import {openApp} from './runtime.mjs';

async function listener(t,handler) {
 const server=createServer(handler).listen(0,'127.0.0.1');
 await once(server,'listening');
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 return server;
}

async function browserPage(t,kdc,user) {
 const profile=await mkdtemp(new URL('../../.cache/kerberos-browser-',import.meta.url).pathname);
 // A fresh Linux Chromium profile defers loading GSSAPI until it sees Negotiate.
 // Preload that preference so the first challenge can use the test ticket cache.
 await writeFile(join(profile,'Local State'),JSON.stringify({net:{received_http_auth_negotiate_headers:true},
  auth:{server_allowlist:connectorHost,disable_negotiate_cname_lookup:true}}));
 let context;
 t.after(async()=>{await context?.close();await rm(profile,{recursive:true,force:true});});
 context=await chromium.launchPersistentContext(profile,{headless:true,executablePath:process.env.AUTH_CHROMIUM||chromium.executablePath(),env:kdc.credentials(user),
  viewport:{width:1440,height:900},
  args:['--no-sandbox',`--auth-server-allowlist=${connectorHost}`,`--host-resolver-rules=MAP ${connectorHost} 127.0.0.1`]});
 const page=context.pages()[0]??await context.newPage(),cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');
 const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,
  hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 return {context,page,cdp,authenticatorId};
}

test('a domain session opens an assigned app in Chromium and Payroll asks for the employee passkey', {timeout:90000},async t=>{
 const kdc=await kerberosRealm(t);
 const connector=await listener(t),connectorOrigin=`http://${connectorHost}:${connector.address().port}`;
 const callback=await listener(t,(req,res)=>{
  const supplied=new URL(req.url,'http://localhost');
  if(supplied.searchParams.has('code')&&supplied.searchParams.get('state')==='employee-app')res.end('Assigned app opened');
  else res.writeHead(403).end('App sign-in refused');
 });
 const redirectUri=`http://127.0.0.1:${callback.address().port}/callback`;
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const {page,context,cdp,authenticatorId}=await browserPage(t,kdc,'ada');
 const post=async(path,data,status=200)=>{
  const response=await context.request.post(app.origin+path,{headers:{origin:app.origin},data});
  assert.equal(response.status(),status,path);
  return response.json();
 };
 const email=async address=>{
  await post('/auth/identity/email/request',{email:address},202);
  await post('/auth/identity/email/confirm',{token:(await app.link()).searchParams.get('token')});
 };
 const clickPasskey=async(name,action)=>{
  const completed=page.waitForResponse(response=>new URL(response.url()).pathname===`/auth/identity/passkeys/${action}/verify`);
  await page.getByRole('button',{name,exact:true}).click();
  assert.equal((await completed).status(),200);
 };
 const enroll=async()=>{
  await page.goto(app.origin+'/app/methods');
  await clickPasskey('Register a passkey','register');
  // Enrollment replaces the browser session. Wait for the emitted UI to finish.
  await expect(page.getByText('1 registered',{exact:true})).toBeVisible();
 };
 const initial=await app.get('/signin');assert.ok(!(await initial.text()).includes('Continue with company desktop sign-in'));
 await email(app.vars.OWNER_EMAIL);
 await page.goto(app.origin+'/setup');await page.getByRole('checkbox').check();await page.getByRole('button',{name:'Finish setup'}).click();
 await enroll();
 const {credentials:[ownerCredential]}=await cdp.send('WebAuthn.getCredentials',{authenticatorId});
 for(const user of ['ada','suspended'])await post('/api/auth/people/invite',{email:`${user}@example.com`,name:user},201);
 const people=await (await context.request.get(app.origin+'/api/auth/people')).json();
 const ada=people.find(person=>person.email==='ada@example.com').id;
 const suspended=people.find(person=>person.email==='suspended@example.com').id;
 const create=async(name,assign=true)=>{
  const item=await post('/api/auth/oidc-apps/create',{name,authMethod:'none',redirectUris:redirectUri},201);
  if(assign)await post('/api/auth/company-apps/assign',{appId:item.id,principalType:'person',principalId:ada});
  return item;
 };
 const intranet=await create('Intranet'),payroll=await create('Payroll'),other=await create('Unassigned app',false);
 await post('/api/auth/factors/policy',{appId:payroll.id,method:'passkey',maxAgeSeconds:300});
 const ownerCookies=await context.cookies(app.origin);
 await context.clearCookies();await email('suspended@example.com');await context.clearCookies();
 await email('ada@example.com');await enroll();
 const desktopSso={organizationId:'root',connectorOrigin,key:randomBytes(32).toString('base64url'),realm,
  principals:{[`ada@${realm}`]:ada,[`suspended@${realm}`]:suspended}};
 connector.on('request',kerberosHandler({...desktopSso,issuer:app.origin,helper:kdc.helper,local:true}));
 await app.pause();await appendFile(join(app.directory,'.dev.vars'),`AUTH_DESKTOP_SSO=${JSON.stringify(desktopSso)}\n`);await app.resume();
 const authorize=item=>app.origin+'/oidc/authorize?'+new URLSearchParams({client_id:item.clientId,redirect_uri:redirectUri,
  response_type:'code',scope:'openid',state:'employee-app',code_challenge_method:'S256',
  code_challenge:createHash('sha256').update('desktop-journey-code-verifier'.repeat(2)).digest('base64url')});
 const desktopButton=current=>current.getByRole('button',{name:'Continue with company desktop sign-in',exact:true});
 const identity=async current=>(await (await current.request.get(app.origin+'/api/auth/me')).json()).user;
 await context.clearCookies();
 const trace=[];
 page.on('requestfailed',request=>{if(request.isNavigationRequest())trace.push([new URL(request.url()).pathname,request.failure()?.errorText]);});
 page.on('response',response=>{
  if(!response.request().isNavigationRequest())return;
  const url=new URL(response.url()),target=response.headers().location;
  trace.push([url.hostname,url.pathname,response.status(),target?new URL(target,url).pathname:null]);
 });
 await page.goto(authorize(intranet));await desktopButton(page).click();
 await expect(page.getByText('Assigned app opened')).toBeVisible().catch(error=>{console.error(JSON.stringify(trace));throw error;});
 assert.deepEqual((await identity(context)).amr,['dev','kerberos']);
 await page.goto(authorize(other));await expect(page.getByText('App sign-in refused')).toBeVisible();
 await context.clearCookies();
 await page.setViewportSize({width:390,height:844});
 await page.goto(authorize(payroll));
 await desktopButton(page).click();
 await expect(page.getByRole('heading',{name:'Use your passkey'})).toBeVisible();
 await expect(desktopButton(page)).toHaveCount(0);
 assert.deepEqual((await identity(context)).amr,['dev','kerberos']);
 await clickPasskey('Continue with a passkey','authenticate');
 await expect(page.getByText('Assigned app opened')).toBeVisible();
 assert.deepEqual((await identity(context)).amr,['dev','kerberos','hwk']);
 // Simulate Ada selecting her own passkey at the ordinary account chooser.
 await cdp.send('WebAuthn.removeCredential',{authenticatorId,credentialId:ownerCredential.credentialId});
 for(const [policy,signedIn] of [['prompt=login',true],['prompt=login',false],['max_age=0',false]]) {
  if(!signedIn)await context.clearCookies();
  await page.goto(authorize(intranet)+'&'+policy);
  await expect(page.getByRole('heading',{name:'Sign in to Auth'})).toBeVisible();
  await expect(desktopButton(page)).toHaveCount(0);
  await clickPasskey('Continue with a passkey','authenticate');
  await expect(page.getByText('Assigned app opened')).toBeVisible();
  const signed=await identity(context);
  assert.equal(signed.id,ada);
  assert.deepEqual(signed.amr,['dev','hwk']);
 }
 // Only proof from an admitted, unsuspended person's realm principal can sign in.
 await context.clearCookies();await context.addCookies(ownerCookies);
 await post('/api/auth/people/suspend',{id:suspended});
 for(const user of ['unmapped','suspended']) {
  const refused=await browserPage(t,kdc,user);
  await refused.page.goto(authorize(intranet));await desktopButton(refused.page).click();
  await expect(refused.page.getByText('Company desktop sign-in could not be completed. Try another sign-in method.')).toBeVisible();
  assert.equal((await refused.context.request.get(app.origin+'/api/auth/me')).status(),401);
 }
});
