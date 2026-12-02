import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {test} from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {chromium,expect} from '@playwright/test';
import * as oidc from 'openid-client';
import {openApp} from './runtime.mjs';

const exec=promisify(execFile),root=fileURLToPath(new URL('../../',import.meta.url));
const employeeEmail='linux.employee@example.com',maxAgeSeconds=5;

async function emailSignIn(app,context,email) {
 const headers={origin:app.origin};
 assert.equal((await context.request.post(app.origin+'/auth/identity/email/request',{data:{email},headers})).status(),202);
 const link=await app.link();
 const confirmed=await context.request.post(app.origin+'/auth/identity/email/confirm',{data:{token:link.searchParams.get('token')},headers});
 assert.equal(confirmed.status(),200);
}

async function registerPasskey(app,context,page) {
 const cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await page.goto(app.origin+'/app/methods');
 const verification=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify'));
 await page.getByRole('button',{name:'Register a passkey'}).click();
 assert.equal((await verification).status(),200);
 await expect(page.getByRole('button',{name:'Start Linux enrollment'})).toBeVisible();
}

async function readySigningKeys(app) {
 assert.equal((await app.get('/.well-known/openid-configuration')).status,200);
 // The fixture starts with already-published keys. This journey checks the
 // device policy with real token signing and avoids a five-minute cache wait.
 await app.pause();
 await exec(process.execPath,[join(root,'node_modules/wrangler/bin/wrangler.js'),'d1','execute','DB','--local',
  '--persist-to',join(app.directory,'.wrangler/state'),'--config',join(root,'dist/server/wrangler.json'),
  '--command','UPDATE auth_signing_keys SET use_after=published_at'],{env:{...process.env,CI:'true',WRANGLER_SEND_METRICS:'false',X_LOCAL_EXPLORER:'false'}});
 await app.resume();
}

async function relyingParty(t,authOrigin) {
 let config;
 const rp={},pending=new Map();
 const server=createServer(async(req,res)=>{
  const url=new URL(req.url,rp.origin);
  try {
   if(url.pathname==='/start') {
    if(!config) {
     config=await oidc.discovery(new URL(authOrigin),rp.clientId,{},oidc.None(),{execute:[oidc.allowInsecureRequests]});
     oidc.enableNonRepudiationChecks(config);
    }
    const verifier=oidc.randomPKCECodeVerifier(),state=oidc.randomState(),nonce=oidc.randomNonce();
    pending.set(state,{verifier,nonce});
    const location=oidc.buildAuthorizationUrl(config,{redirect_uri:rp.origin+'/cb',scope:'openid email',state,nonce,
     code_challenge:await oidc.calculatePKCECodeChallenge(verifier),code_challenge_method:'S256'});
    res.writeHead(302,{location:location.href});
    return res.end();
   }
   if(url.pathname==='/cb') {
    if(url.searchParams.get('error')==='access_denied') {
     res.writeHead(403,{'content-type':'text/html'});
     return res.end('<h1>Auth refused this sign-in</h1>');
    }
    const state=url.searchParams.get('state'),flow=pending.get(state);
    pending.delete(state);
    const tokens=await oidc.authorizationCodeGrant(config,url,{pkceCodeVerifier:flow.verifier,expectedNonce:flow.nonce,expectedState:state});
    assert.equal(tokens.claims().email,employeeEmail);
    const profile=await oidc.fetchUserInfo(config,tokens.access_token,tokens.claims().sub);
    assert.equal(profile.email,employeeEmail);
    rp.accessToken=tokens.access_token;
    res.writeHead(200,{'content-type':'text/html'});
    return res.end('<h1>Signed in to the company app</h1>');
   }
   res.writeHead(404);
   res.end();
  }catch {
   res.writeHead(400,{'content-type':'text/html'});
   res.end('<h1>Code exchange refused</h1>');
  }
 });
 await new Promise(done=>server.listen(0,'127.0.0.1',done));
 t.after(()=>new Promise(done=>server.close(done)));
 rp.origin=`http://localhost:${server.address().port}`;
 return rp;
}

test('Linux connector pairing and OIDC device trust work on desktop and mobile',async t=>{
 for(const width of [1440,390]) {
  t.diagnostic(`Device trust at ${width}px`);
  await checkDeviceBrowser(t,width);
 }
});

async function checkDeviceBrowser(t,width) {
 const app=await openApp();
 t.after(()=>app.close());
 await app.claim();
 await readySigningKeys(app);
 const rp=await relyingParty(t,app.origin);
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const viewport={width,height:900};
 const owner=await browser.newContext({viewport}),admin=await owner.newPage(),employee=await browser.newContext({viewport}),worker=await employee.newPage();
 await emailSignIn(app,owner,app.vars.OWNER_EMAIL);
 await admin.goto(app.origin+'/setup');
 await admin.getByRole('checkbox').check();
 await admin.getByRole('button',{name:'Finish setup'}).click();
 await expect(admin).toHaveURL(app.origin+'/app');
 await registerPasskey(app,owner,admin);
 const ownerPost=(path,data)=>owner.request.post(app.origin+'/api/auth/'+path,{data,headers:{origin:app.origin}});
 assert.equal((await ownerPost('people/invite',{email:employeeEmail,name:'Linux Employee'})).status(),201);
 await emailSignIn(app,employee,employeeEmail);
 await registerPasskey(app,employee,worker);
 const person=(await (await employee.request.get(app.origin+'/api/auth/me')).json()).user.id;
 const registered=await ownerPost('oidc-apps/create',{name:'Protected Wiki',authMethod:'none',redirectUris:rp.origin+'/cb',launchUrl:rp.origin+'/start'});
 assert.equal(registered.status(),201);
 const {id,clientId}=await registered.json();
 rp.clientId=clientId;
 assert.equal((await ownerPost('company-apps/assign',{appId:id,principalType:'person',principalId:person})).status(),200);
 await admin.goto(app.origin+'/app/apps');
 const wiki=admin.getByRole('region',{name:'Protected Wiki'});
 await wiki.getByText('Linux device trust',{exact:true}).click();
 await wiki.getByLabel('Device trust',{exact:true}).selectOption('true');
 await wiki.getByLabel('Maximum check-in age (seconds)').fill(String(maxAgeSeconds));
 await wiki.getByRole('button',{name:'Save device trust policy'}).click();
 await expect(wiki.getByText('Linux device trust · required every 5 seconds')).toBeVisible();

 const panel=worker.getByRole('region',{name:'Linux devices'});
 const downloading=worker.waitForEvent('download');
 await panel.getByRole('link',{name:'Download the Linux connector'}).click();
 const directory=app.directory,script=join(directory,'linux-device.mjs');
 await (await downloading).saveAs(script);
 const connector=(...args)=>exec(process.execPath,[script,...args],{cwd:directory,env:{...process.env,XDG_STATE_HOME:join(directory,'device-state')}});
 const command=worker.locator('[data-device-command]');
 const startPairing=async()=>{
  const response=worker.waitForResponse(response=>response.url().endsWith('/devices/pair/start'));
  await panel.getByRole('button',{name:'Start Linux enrollment'}).click();
  assert.equal((await response).status(),200);
  await expect(command).toContainText('linux-device.mjs pair');
  const [, ,action,issuer,pairing]=(await command.textContent()).split(' ');
  assert.equal(action,'pair');
  assert.equal(issuer,app.origin);
  return (await connector(action,issuer,pairing)).stdout.trim();
 };
 const finishPairing=async response=>{
  await panel.getByLabel('Device name').fill('Linux laptop');
  await panel.getByLabel('Pairing response').fill(response);
  await Promise.all([
   worker.waitForEvent('load',{timeout:10000}),
   panel.getByRole('button',{name:'Pair Linux device'}).click(),
  ]);
  await expect(panel.getByText('Paired to this sign-in',{exact:true})).toBeVisible();
  const command=await panel.getByText(/^node \.\/linux-device\.mjs watch /).textContent();
  return command.split(' ').slice(3);
 };
 const original=await finishPairing(await startPairing());

 const launch=async()=>worker.goto(rp.origin+'/start');
 await launch();
 await expect(worker.getByRole('heading',{name:'Auth refused this sign-in'})).toBeVisible();
 await worker.goto(app.origin+'/app/methods');
 const replacement=await startPairing();
 // Starting a replacement must leave the original pairing usable until Auth
 // accepts the replacement, including for connectors without an explicit ID.
 await connector('check-in',app.origin);
 const current=await finishPairing(replacement);
 assert.ok(current.join(' ')!==original.join(' '),'a completed re-pairing gets its own check-in command');
 await assert.rejects(connector('check-in',...original),/HTTP 403/);
 const unpaired=await browser.newContext({viewport});
 await emailSignIn(app,unpaired,employeeEmail);
 const other=await unpaired.newPage();
 await connector('check-in',...current);
 await worker.goto(app.origin+'/app/account');
 await worker.locator('[data-launcher-tile]',{hasText:'Protected Wiki'}).getByRole('link',{name:'Open',exact:true}).click();
 await expect(worker.getByRole('heading',{name:'Signed in to the company app'})).toBeVisible();
 await other.goto(rp.origin+'/start');
 await expect(other.getByRole('heading',{name:'Auth refused this sign-in'})).toBeVisible();
 await delay(maxAgeSeconds*1000);
 const userinfo=()=>app.get('/oidc/userinfo',{authorization:'Bearer '+rp.accessToken});
 assert.equal((await userinfo()).status,401);
 await launch();
 await expect(worker.getByRole('heading',{name:'Auth refused this sign-in'})).toBeVisible();
 await worker.goto(app.origin+'/app/account');
 await worker.locator('[data-launcher-tile]',{hasText:'Protected Wiki'}).getByRole('link',{name:'Open',exact:true}).click();
 await expect(worker.getByRole('region',{name:'Linux devices'})).toContainText('This app requires a paired Linux device');

 // Fresh check-ins recover access. Hold a real code until after revocation
 // to prove that refusing new authorizations is insufficient by itself.
 await admin.goto(app.origin+'/app/methods');
 const row=admin.locator('.data-row',{hasText:'Linux laptop'});
 await expect(row).toContainText(employeeEmail);
 await connector('check-in',...current);
 assert.equal((await userinfo()).status,200);
 const start=await employee.request.get(rp.origin+'/start',{maxRedirects:0});
 const authorization=await employee.request.get(start.headers().location,{maxRedirects:0});
 const callback=authorization.headers().location;
 assert.ok(new URL(callback).searchParams.has('code'));
 admin.once('dialog',dialog=>dialog.accept());
 await row.getByRole('button',{name:'Revoke trust'}).click();
 await expect(row).toContainText('Trust revoked');
 await worker.goto(callback);
 await expect(worker.getByRole('heading',{name:'Code exchange refused'})).toBeVisible();
 await launch();
 await expect(worker.getByRole('heading',{name:'Auth refused this sign-in'})).toBeVisible();
 assert.equal((await userinfo()).status,401);
 await assert.rejects(connector('check-in',...current),/HTTP 403/);
 const events=await (await owner.request.get(app.origin+'/api/auth/audit')).json();
 assert.ok(events.events.some(event=>event.event==='linux_device_revoked'));
}
