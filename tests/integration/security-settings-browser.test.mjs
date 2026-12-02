import {deliveryBrowser} from './helpers/delivery-journey.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {chromium,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import {openApp} from './runtime.mjs';

const domain='employer.example.invalid',employee=`erin.park@${domain}`;

async function successfulAction(page,path,button,status=200) {
 const response=page.waitForResponse(answer=>new URL(answer.url()).pathname===path&&answer.request().method()==='POST');
 const navigation=page.waitForNavigation({waitUntil:'domcontentloaded'});
 await button.click();
 const answer=await response;
 if(answer.status()!==status)assert.equal(answer.status(),status,await answer.text());
 await navigation;
}

async function ownerSetup(app,page) {
 await page.goto(app.origin+'/signin?returnTo=%2Fsetup');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);
 const requested=page.waitForResponse(answer=>answer.url().endsWith('/auth/identity/email/request'));
 await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 assert.equal((await requested).status(),202);
 await page.goto((await app.link()).href);
 await page.getByRole('button',{name:'Continue to Auth'}).click();
 await expect(page).toHaveURL(app.origin+'/setup');
 await page.getByRole('checkbox').check();
 await page.getByRole('button',{name:'Finish setup'}).click();
 await expect(page).toHaveURL(app.origin+'/app');
 await page.goto(app.origin+'/app/methods');
 await successfulAction(page,'/auth/identity/passkeys/register/verify',page.getByRole('button',{name:'Register a passkey'}));
}

async function tooltipAudit(page,directory,name,width) {
 const controls=page.locator('[data-tooltip]:visible');
 assert.ok(await controls.count(),'shared shell exposes its icon control tooltips');
 for(const control of await controls.all()) {
  const label=await control.getAttribute('data-tooltip');
  await expect(control).toHaveAccessibleName(/\S/);
  await page.locator('h1').click();await page.mouse.move(0,0);
  await control.hover();await page.waitForTimeout(300);
  const tooltip=page.getByRole('tooltip');
  await expect(tooltip).toHaveText(label);
  const key=label.toLowerCase().replace(/\W+/g,'-');
  await page.screenshot({path:join(directory,`security-${name}-${width}-${key}-hover.png`),fullPage:true});
  await page.mouse.move(0,0);await control.focus();
  await expect(tooltip).toHaveText(label);
  await page.screenshot({path:join(directory,`security-${name}-${width}-${key}-focus.png`),fullPage:true});
  await page.keyboard.press('Escape');
  await expect(tooltip).toBeHidden();
 }
 await page.locator('h1').click();await page.mouse.move(0,0);
}

test('security settings: prove and revoke employer ownership, preview affected workers, and authorize persistent notification preferences at desktop and mobile',async t=>{
 // Only the external DNS transport is substituted. The emitted Worker owns
 // challenges, authorization, policy, sessions, persistence and rendering.
 const records=new Map(),queries=[];
 const app=await openApp({outboundService:async request=>{
  const url=new URL(request.url);
  if(url.origin==='https://cloudflare-dns.com'&&url.pathname==='/dns-query') {
   assert.equal(url.searchParams.get('type'),'TXT');
   const name=url.searchParams.get('name');queries.push(name);
   return Response.json({Status:0,Answer:records.has(name)?[{name:name+'.',type:16,TTL:60,data:JSON.stringify(records.get(name))}]:[]});
  }
  return fetch(request);
 }});
 t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:1440,height:1000}}),page=await context.newPage();
 const cdp=await context.newCDPSession(page);await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const directory=process.env.AUTH_SCREENSHOTS||join(tmpdir(),'auth-security-settings-journey');await mkdir(directory,{recursive:true});
 const ownership=()=>page.getByRole('region',{name:'Verified employer domains'});
 const card=()=>ownership().getByRole('article').filter({has:page.getByRole('heading',{name:domain,exact:true})});
 const snapshot=async(name,prepare=async()=>{},auditTooltips=false)=>{
  for(const width of [1440,390]) {
   await page.setViewportSize({width,height:1000});await page.reload();await prepare();
   await expect(page.locator('h1')).toBeVisible();
   const accessibility=await new AxeBuilder({page}).analyze();
   assert.deepEqual(accessibility.violations.filter(item=>['serious','critical'].includes(item.impact)).map(item=>({id:item.id,nodes:item.nodes.map(node=>node.target)})),[],`${name} accessibility at ${width}`);
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${name} fits ${width}px`);
   await page.screenshot({path:join(directory,`security-${name}-${width}.png`),fullPage:true});
   if(auditTooltips)await tooltipAudit(page,directory,name,width);
  }
  await page.setViewportSize({width:1440,height:1000});
 };
 const domainSnapshots=async state=>{
  for(const section of ['methods','people']) {
   await page.goto(app.origin+'/app/'+section);
   await snapshot(`domains-${state}-${section}`,async()=>{
    await expect(card().getByText(new RegExp(`^${state} ·`))).toBeVisible();
    await card().getByText('Preview affected people',{exact:true}).click();
    await expect(card().getByRole('list')).toContainText(employee);
   },state==='verified');
  }
 };

 await ownerSetup(app,page);

 const invited=await context.request.post(app.origin+'/api/auth/people/invite',{headers:{origin:app.origin},data:{name:'Erin Park',email:employee}});
 assert.equal(invited.status(),201,await invited.text());
 await ownership().getByLabel('Employer domain',{exact:true}).fill(domain);
 await successfulAction(page,'/api/auth/domains/challenge',ownership().getByRole('button',{name:'Start ownership challenge'}),201);
 const response=await context.request.get(app.origin+'/api/auth/domains');
 assert.equal(response.status(),200);
 const model=(await response.json()).domains.find(entry=>entry.domain===domain);
 assert.ok(model,'the ownership challenge is stored');
 await page.screenshot({path:join(directory,'security-challenge-created.png'),fullPage:true});
 assert.equal(await card().count(),1,await ownership().innerText());
 const label=await card().getByLabel('TXT name',{exact:true}).inputValue(),value=await card().getByLabel('TXT value',{exact:true}).inputValue();
 assert.equal(label,model.label);assert.equal(value,model.value);
 await expect(card().getByLabel('TXT name',{exact:true})).toHaveAttribute('readonly','');
 await expect(card().getByLabel('TXT value',{exact:true})).toHaveAttribute('readonly','');
 await domainSnapshots('pending');

 // A real verification attempt before publishing TXT remains pending.
 const missingTXT=page.waitForResponse(answer=>answer.url().endsWith('/api/auth/domains/verify'));
 await card().getByRole('button',{name:'Verify ownership'}).click();
 assert.equal((await missingTXT).status(),409);
 await expect(page.locator('[data-auth-status][role="alert"]')).toBeVisible();
 await expect(card().getByRole('button',{name:'Verify ownership'})).toBeEnabled();
 records.set(label,value);
 await successfulAction(page,'/api/auth/domains/verify',card().getByRole('button',{name:'Verify ownership'}));
 assert.ok(queries.length&&queries.every(name=>name===label),'the Worker verifies the exact challenge through its DNS endpoint');
 await page.getByRole('button',{name:'Allow a domain',exact:true}).click();
 const allow=page.getByRole('dialog',{name:'Allow a domain'});
 await allow.getByLabel('Domain',{exact:true}).fill(domain);
 await successfulAction(page,'/api/auth/people/domain',allow.getByRole('button',{name:'Allow a domain',exact:true}),201);
 await expect(page.getByRole('region',{name:'Allowed domains'})).toContainText(domain);

 const worker=await browser.newContext();t.after(()=>worker.close());
 assert.equal((await worker.request.post(app.origin+'/auth/identity/email/request',{headers:{origin:app.origin},data:{email:employee}})).status(),202);
 const workerLink=await app.link();
 assert.equal((await worker.request.post(app.origin+'/auth/identity/email/confirm',{headers:{origin:app.origin},data:{token:workerLink.searchParams.get('token')}})).status(),200);
 assert.equal((await worker.request.get(app.origin+'/app',{maxRedirects:0})).status(),200);
 await page.reload();
 await expect(page.getByRole('row').filter({hasText:employee})).toContainText('Erin Park');
 await domainSnapshots('verified');
 page.once('dialog',dialog=>dialog.accept());
 await successfulAction(page,'/api/auth/domains/revoke',card().getByRole('button',{name:'Revoke ownership'}));
 await domainSnapshots('revoked');
 assert.equal((await worker.request.get(app.origin+'/app',{maxRedirects:0})).status(),303,'revoked ownership blocks an affected worker session');
 assert.equal((await context.request.get(app.origin+'/api/auth/people')).status(),200,'the owner retains administration while the affected worker is blocked');

 await page.goto(app.origin+'/app/account');
 const preferences=()=>page.locator('details').filter({has:page.getByText('Security notification preferences',{exact:true})});
 const openPreferences=async()=>{
  await preferences().getByText('Security notification preferences',{exact:true}).click();
  await expect(preferences().getByRole('button',{name:'Save notification preferences'})).toBeVisible();
 };
 await snapshot('notifications-before-consent',openPreferences);
 const email=()=>preferences().getByRole('checkbox',{name:/^Authorize security email/});
 const newBrowser=()=>preferences().getByRole('checkbox',{name:'Send new browser notices'});
 const endSessions=()=>preferences().getByRole('checkbox',{name:/^End all Auth sessions/});
 const consent=()=>preferences().getByRole('checkbox',{name:'I authorize these notifications, recipients and report responses.'});
 await expect(email()).not.toBeChecked();
 await email().check();await endSessions().check();await newBrowser().check();
 const ownerOption=preferences().getByRole('option',{name:new RegExp(app.vars.OWNER_EMAIL.replaceAll('.','\\.'))});
 const ownerId=await ownerOption.getAttribute('value');assert.ok(ownerId);
 await preferences().getByLabel('Security owner',{exact:true}).selectOption(ownerId);
 await expect(preferences().getByText(/Recovery started, factor reset or removal, and administrator role notices are mandatory/)).toBeVisible();
 await consent().check();
 await successfulAction(page,'/api/auth/notifications/settings',preferences().getByRole('button',{name:'Save notification preferences'}));
 const savedPreferences=async enabled=>{
  await openPreferences();
  await expect(email()).toBeChecked();await expect(newBrowser()).toBeChecked({checked:enabled});
  await expect(endSessions()).toBeChecked();
  await expect(preferences().getByLabel('Security owner',{exact:true})).toHaveValue(ownerId);
  await expect(consent()).not.toBeChecked();
 };
 await snapshot('notifications-new-browser-on',()=>savedPreferences(true),true);
 await newBrowser().uncheck();await consent().check();
 await successfulAction(page,'/api/auth/notifications/settings',preferences().getByRole('button',{name:'Save notification preferences'}));
 await snapshot('notifications-new-browser-off',()=>savedPreferences(false));
 // Read the new-device action from the real private development mailbox.
 const signedOut=await browser.newContext();t.after(()=>signedOut.close());
 assert.equal((await signedOut.request.post(app.origin+'/auth/identity/email/request',{headers:{origin:app.origin},data:{email:app.vars.OWNER_EMAIL}})).status(),202);
 const loginLink=await app.link();
 // Notices are enabled again through their public administration door.
 const notificationState=await(await context.request.get(app.origin+'/api/auth/notifications')).json();
 const restored=await context.request.post(app.origin+'/api/auth/notifications/settings',{headers:{origin:app.origin},data:{...notificationState.policy,newDevice:true,confirm:true}});assert.equal(restored.status(),200);
 assert.equal((await signedOut.request.post(app.origin+'/auth/identity/email/confirm',{headers:{origin:app.origin},data:{token:loginLink.searchParams.get('token')}})).status(),200);
 const mailbox=await(await app.get('/__dev/outbox',{'x-rer-dev-key':app.vars.RER_DEV_KEY})).text();
 const messagePath=mailbox.match(/href="(\/__dev\/outbox\?message=[^"]+)"/)?.[1];assert.ok(messagePath);
 const detail=await(await app.get(messagePath.replaceAll('&amp;','&'),{'x-rer-dev-key':app.vars.RER_DEV_KEY})).text();
 const reportUrl=detail.match(/https?:\/\/[^\s<>"]+\/api\/auth\/notifications\/report\?token=[^\s<>"]+/)?.[0];assert.ok(reportUrl,'new-device email has its report action');
 const publicContext=await browser.newContext(),reportPage=await publicContext.newPage();t.after(()=>publicContext.close());
 await reportPage.goto(reportUrl.replaceAll('&amp;','&'));
 for(const [state,title] of [['reported','Suspicious activity reported'],['unavailable','Report unavailable']]) {
  if(state==='unavailable')await reportPage.goto(reportUrl.replaceAll('&amp;','&'));
  for(const width of [1440,390]) {
   await reportPage.setViewportSize({width,height:1000});await expect(reportPage.getByRole('heading',{name:title,exact:true})).toBeVisible();
   assert.ok(await reportPage.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await reportPage.screenshot({path:join(directory,`security-report-${state}-${width}.png`),fullPage:true});
  }
 }
 assert.equal((await signedOut.request.get(app.origin+'/api/auth/me')).status(),401);
 // Sign in again with the existing browser-bound hardware key to review it.
 await page.goto(app.origin+'/signin?returnTo=%2Fapp%2Faccount');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);
 await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 await page.goto((await app.link()).href);await page.getByRole('button',{name:'Continue to Auth'}).click();
 await page.goto(app.origin+'/app/methods');
 await page.getByRole('button',{name:'Continue with a passkey'}).click();await expect(page.getByRole('button',{name:'Register a passkey'})).toBeVisible();
 await page.goto(app.origin+'/app/account');
 await snapshot('notifications-report-open',async()=>{await expect(page.getByRole('button',{name:'Mark reviewed'})).toBeVisible();});
 await successfulAction(page,'/api/auth/notifications/resolve',page.getByRole('button',{name:'Mark reviewed'}));
 await snapshot('notifications-report-reviewed',async()=>{await expect(page.getByText('Reviewed',{exact:true})).toBeVisible();});
 assert.deepEqual(errors,[],'no browser runtime errors');

});


test('mail delivery diagnostics distinguish private outbox and signed provider outcomes at desktop and mobile',async t=>{
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:1440,height:1000}}),page=await context.newPage(),cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 const directory=process.env.AUTH_SCREENSHOTS||join(tmpdir(),'auth-delivery-journey');await mkdir(directory,{recursive:true});
 await ownerSetup(app,page);
 for(const width of [1440,390]) {
  await page.setViewportSize({width,height:1000});await page.goto(app.origin+'/app/methods');
  const panel=page.getByRole('region',{name:'Mail delivery'});await expect(panel).toContainText('Private local outbox');
  await panel.getByText('Recent delivery attempts',{exact:true}).click();await expect(panel).toContainText('local outbox');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'private outbox fits '+width);
  await page.screenshot({path:join(directory,`security-mail-local-${width}.png`),fullPage:true});await panel.screenshot({path:join(directory,`security-mail-local-${width}-panel.png`)});
  await tooltipAudit(page,directory,'mail-delivery',width);
 }
 await app.pause();await deliveryBrowser(t,browser,directory);
});

test('attack protection settings persist, explain refusal and preserve proved recovery at desktop and mobile',async t=>{
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--no-sandbox','--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:1440,height:1000}}),page=await context.newPage(),cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 const directory=process.env.AUTH_SCREENSHOTS||join(tmpdir(),'auth-abuse-journey');await mkdir(directory,{recursive:true});
 await ownerSetup(app,page);
 const panel=()=>page.getByRole('region',{name:'Attack protection'});
 await panel().getByLabel('Attempts per source',{exact:true}).fill('2');
 await panel().getByLabel('Combined attempts',{exact:true}).fill('4');
 await panel().getByLabel('Cooldown seconds',{exact:true}).fill('30');
 await expect(panel().getByRole('status')).toHaveText('Changes saved.');
 await page.reload();
 await expect(panel().getByLabel('Attempts per source',{exact:true})).toHaveValue('2');
 await expect(panel().getByLabel('Combined attempts',{exact:true})).toHaveValue('4');
 await expect(panel().getByLabel('Cooldown seconds',{exact:true})).toHaveValue('30');
 const snapshot=async state=>{
  for(const width of [1440,390]) {
   await page.setViewportSize({width,height:1000});
   if(width===1440)assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),state+' fits '+width);
   await page.screenshot({path:join(directory,`abuse-${state}-${width}.png`),fullPage:true});
   if(state==='configured'&&width===390)for(const control of await page.locator('[data-tooltip]:visible').all()) {
    const name=(await control.getAttribute('data-tooltip')).toLowerCase().replace(/\W+/g,'-');
    await control.hover();await page.waitForTimeout(350);
    await page.screenshot({path:join(directory,`abuse-${width}-${name}-hover.png`),fullPage:true});
    await page.mouse.move(0,0);await control.focus();
    await page.screenshot({path:join(directory,`abuse-${width}-${name}-focus.png`),fullPage:true});
    await page.keyboard.press('Escape');await page.locator('h1').click();
   }
  }
  await page.setViewportSize({width:1440,height:1000});
 };
 await snapshot('configured');
 const refused=page.waitForResponse(answer=>answer.url().endsWith('/auth/identity/passkeys/register/options'));
 await page.getByRole('button',{name:'Register a passkey'}).click();
 assert.equal((await refused).status(),429,'the configured source budget is enforced by the emitted Worker');
 await expect(page.locator('[data-auth-status][role="alert"]')).toContainText('Too many attempts');
 await snapshot('refused');
 await page.reload();await panel().getByText('Recent attack refusals',{exact:true}).click();
 await expect(panel()).toContainText('source_limit');
 await tooltipAudit(page,directory,'attack-protection',1440);
 // Anonymous traffic cannot exhaust the authenticated recovery session.
 const outsider=await browser.newContext();t.after(()=>outsider.close());
 for(let i=0;i<5;i++)await outsider.request.post(app.origin+'/api/auth/recovery/start',{headers:{origin:app.origin},data:{}});
 await page.goto(app.origin+'/app/account');page.once('dialog',dialog=>dialog.accept());
 await successfulAction(page,'/api/auth/recovery/start',page.getByRole('button',{name:'Request passkey recovery'}),201);
 await expect(page.getByText('Your recovery request',{exact:true})).toBeVisible();
 await snapshot('proved-recovery');
 await successfulAction(page,'/api/auth/recovery/cancel',page.getByRole('button',{name:'Cancel request'}));
 await expect(page.getByText('No passkey recovery requests are pending.',{exact:true})).toBeVisible();
 await snapshot('recovery-cancelled');
 await page.goto(app.origin+'/app/methods');
 const ended=await context.request.post(app.origin+'/api/auth/signout',{headers:{origin:app.origin},data:{}});assert.equal(ended.status(),200);
 const unsaved=page.waitForResponse(answer=>answer.url().endsWith('/api/auth/abuse/configure'));
 await panel().getByLabel('Attempts per source',{exact:true}).fill('3');
 assert.equal((await unsaved).status(),401,'autosave preserves the session authority check');
 await expect(panel().getByRole('status')).toContainText('Changes have not been saved.');
 await snapshot('unsaved');
});

import {factorsJourney} from './helpers/factors-journey.mjs';
test("Hosted sign-in settings verify factors, country step-up, branding and published password rules",async t=>{
 t.diagnostic("native multifactor settings enroll TOTP, publish app assurance and end sessions on factor loss or code rotation");
 await factorsJourney(t);
 t.diagnostic("new-country settings persist and an unavailable country prompts for a passkey before the OIDC callback");
 await checkCountryInBrowser(t);
 t.diagnostic("employer sign-in branding stays private until published and rolls back within its employer");
 await checkBrandingInBrowser(t);
 t.diagnostic("password policies preview and publish from Sign-in methods and enable employee web sign-in");
 await checkPasswordPolicyInBrowser(t);
});

async function checkCountryInBrowser(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--no-sandbox','--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:390,height:900}}),page=await context.newPage(),cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await ownerSetup(app,page);
 const settings=page.getByRole('region',{name:'New-country passkey check'});
 await expect(settings.getByLabel('New country',{exact:true})).toHaveValue('off');
 await settings.getByLabel('New country',{exact:true}).selectOption('passkey');
 await settings.getByLabel('Country unavailable',{exact:true}).selectOption('passkey');
 await successfulAction(page,'/api/auth/factors/country-policy',settings.getByRole('button',{name:'Save country rule'}));
 await expect(settings.getByLabel('New country',{exact:true})).toHaveValue('passkey');
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));

 const rp=createServer((_request,response)=>{
  response.writeHead(200,{'content-type':'text/html'});response.end('<!doctype html><title>Expenses</title><p>Signed in</p>');
 });
 await new Promise(resolve=>rp.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>rp.close(resolve)));
 const redirect=`http://127.0.0.1:${rp.address().port}/callback`;
 const post=(path,data)=>context.request.post(app.origin+'/api/auth/'+path,{headers:{origin:app.origin},data});
 const registered=await post('oidc-apps/create',{name:'Expenses',authMethod:'client_secret_basic',redirectUris:redirect});assert.equal(registered.status(),201,await registered.text());
 const client=await registered.json();
 const people=await (await context.request.get(app.origin+'/api/auth/people')).json();
 const owner=people.find(person=>person.email===app.vars.OWNER_EMAIL);
 assert.equal((await post('company-apps/assign',{appId:client.id,principalType:'person',principalId:owner.id,role:'member'})).status(),200);
 const authQuery=new URLSearchParams({client_id:client.clientId,redirect_uri:redirect,response_type:'code',scope:'openid',state:'country-browser'});
 await page.goto(app.origin+'/oidc/authorize?'+authQuery);
 await expect(page.getByRole('heading',{name:'Confirm with a passkey'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Email me a sign-in link'})).toHaveCount(0);
 await page.getByRole('button',{name:'Continue with a passkey'}).click();
 await page.waitForURL(redirect+'*');
 const callback=new URL(page.url());assert.ok(callback.searchParams.get('code'));assert.equal(callback.searchParams.get('state'),'country-browser');
 await page.goto(app.origin+'/app/activity?event=oidc_country_decision');
 await expect(page.getByRole('region',{name:'Activity table'}).getByText(/passkey verified/i)).toBeVisible();
}

async function checkBrandingInBrowser(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const admin=await browser.newContext(),page=await admin.newPage(),cdp=await admin.newCDPSession(page);
 await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await ownerSetup(app,page);

 const publicBrowser=await browser.newContext();
 const publicPage=await publicBrowser.newPage();
 const post=(context,path,data)=>context.request.post(app.origin+path,{headers:{origin:app.origin},data});
 const created=await post(admin,'/api/auth/organizations/create',{name:'Northwind employer'});
 assert.equal(created.status(),201);
 const {id}=await created.json(),prefix='/org/'+id;
 const other=await post(admin,'/api/auth/organizations/create',{name:'Fabrikam employer'});
 assert.equal(other.status(),201);
 const otherPrefix='/org/'+(await other.json()).id;
 const actionPath=(scope,action)=>scope+'/api/auth/signin-branding/'+action;
 const panel=page.getByRole('region',{name:'Sign-in branding'});
 const preview=panel.getByRole('region',{name:'Private preview'});
 const showPreview=async(scope,name,welcome)=>{
  await panel.getByLabel('Employer name',{exact:true}).fill(name);
  await panel.getByLabel('Welcome message (optional)',{exact:true}).fill(welcome);
  await successfulAction(page,actionPath(scope,'preview'),panel.getByRole('button',{name:'Preview changes'}));
  await expect(preview).toContainText('Sign in to '+name);
  await expect(preview).toContainText(welcome);
 };
 const publish=scope=>successfulAction(page,actionPath(scope,'publish'),preview.getByRole('button',{name:'Publish preview'}));
 const signedOut=async(scope,name,welcome,hidden)=>{
  await publicPage.goto(app.origin+scope+'/signin');
  await expect(publicPage.getByRole('heading',{level:1})).toHaveText('Sign in to '+name);
  if(welcome)await expect(publicPage.getByText(welcome,{exact:true})).toBeVisible();
  else await expect(publicPage.locator('.signin-welcome')).toHaveCount(0);
  if(hidden)assert.ok(!(await publicPage.content()).includes(hidden));
  await expect(publicPage.getByRole('button',{name:'Email me a sign-in link'})).toBeEnabled();
 };

 await showPreview('','Contoso','Welcome to the Contoso team.');
 await publish('');
 assert.equal((await post(admin,actionPath(prefix,'preview'),{revision:'',name:'Contoso',welcome:'Foreign write'})).status(),401);
 await signedOut(prefix,'Auth');
 await signedOut('','Contoso','Welcome to the Contoso team.');

 await page.goto(app.origin+prefix+'/signin?returnTo=%2Fapp%2Fmethods');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);
 const requested=page.waitForResponse(response=>response.url().endsWith('/auth/identity/email/request'));
 await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 assert.equal((await requested).status(),202);
 await page.goto((await app.link(prefix)).href);
 await page.getByRole('button',{name:'Continue to Auth'}).click();
 await expect(page).toHaveURL(app.origin+prefix+'/app/methods');
 await expect(panel).toHaveCount(0);
 assert.equal((await post(admin,actionPath(prefix,'preview'),{revision:'',name:'Northwind',welcome:'Email only'})).status(),403);
 await successfulAction(page,prefix+'/auth/identity/passkeys/register/verify',page.getByRole('button',{name:'Register a passkey'}));

 await showPreview(prefix,'Northwind','Welcome to Northwind.');
 await publish(prefix);
 await signedOut(prefix,'Northwind','Welcome to Northwind.');
 const reviewedRevision=await panel.locator('input[name="revision"]').first().inputValue();
 const newName='Northwind & Partners';
 const newWelcome='Welcome, <Northwind> colleagues.';
 await showPreview(prefix,newName,newWelcome);
 await signedOut(prefix,'Northwind','Welcome to Northwind.','Northwind &amp; Partners');
 const privatePage=await publicBrowser.request.get(app.origin+prefix+'/app/methods',{maxRedirects:0});
 assert.equal(privatePage.status(),303);
 assert.ok(!(await privatePage.text()).includes(newName));
 assert.equal((await post(publicBrowser,actionPath(prefix,'publish'),{revision:reviewedRevision})).status(),401);
 assert.equal((await post(admin,actionPath(prefix,'publish'),{revision:reviewedRevision})).status(),409);
 await publish(prefix);
 await expect(preview).toHaveCount(0);
 await publicPage.setViewportSize({width:390,height:850});
 await signedOut(prefix,newName,newWelcome);
 assert.ok(await publicPage.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 await signedOut(otherPrefix,'Auth');
 const nested=await publicBrowser.request.get(app.origin+otherPrefix+prefix+'/signin');
 assert.equal(nested.status(),404);
 assert.ok(!(await nested.text()).includes(newName));
 await signedOut('','Contoso','Welcome to the Contoso team.');

 page.once('dialog',dialog=>dialog.accept());
 await successfulAction(page,actionPath(prefix,'rollback'),panel.getByRole('button',{name:'Roll back branding'}));
 await signedOut(prefix,'Northwind','Welcome to Northwind.','Northwind &amp; Partners');
 await signedOut('','Contoso','Welcome to the Contoso team.');
}

async function checkPasswordPolicyInBrowser(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 async function openBrowser(width) {
  const context=await browser.newContext({viewport:{width,height:1000}}),page=await context.newPage();
  const cdp=await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  return {context,page};
 }
 const owner=await openBrowser(390),worker=await openBrowser(390);
 await worker.page.goto(app.origin+'/signin');
 await expect(worker.page.getByText('Use a password',{exact:true})).toHaveCount(0);
 await ownerSetup(app,owner.page);
 const email='casey@example.test';
 async function post(browser,path,data,status=200) {
  const response=await browser.context.request.post(app.origin+path,{headers:{origin:app.origin},data});
  assert.equal(response.status(),status,await response.text());
  return response.json();
 }
 await post(owner,'/api/auth/people/invite',{name:'Casey Worker',email},201);
 await post(worker,'/auth/identity/email/request',{email},202);
 await post(worker,'/auth/identity/email/confirm',{token:(await app.link()).searchParams.get('token')});
 await worker.page.goto(app.origin+'/app/methods');
 await successfulAction(worker.page,'/auth/identity/passkeys/register/verify',worker.page.getByRole('button',{name:'Register a passkey'}));
 for(const name of ['Engineering','Support']) {
  const group=await post(owner,'/api/auth/groups/create',{name},201);
  await post(owner,'/api/auth/groups/add',{groupId:group.id,email});
 }
 await owner.page.reload();
 const panel=owner.page.getByRole('region',{name:'Password policies'});
 const publish=panel.getByRole('button',{name:'Publish password policies'});
 await expect(publish).toBeDisabled();
 await panel.getByLabel('Enable employee password sign-in').check();
 for(const [index,name] of ['Engineering','Support'].entries()) {
  await panel.getByRole('button',{name:'Add group policy'}).click();
  await panel.getByRole('group',{name:'Priority '+(index+1)}).getByLabel('Group',{exact:true}).selectOption({label:name});
 }
 const preview=panel.getByRole('button',{name:'Preview affected employees'});
 await preview.click();
 await expect(panel.getByText('Engineering (priority 1)',{exact:true})).toBeVisible();
 await panel.getByRole('group',{name:'Priority 2'}).getByRole('button',{name:'Move up'}).click();
 await expect(publish).toBeDisabled();
 const first=panel.getByRole('group',{name:'Priority 1'});
 await first.getByLabel('Minimum length').fill('16');
 await first.getByLabel('Symbol required').check();
 await first.getByLabel('Failed attempts before lockout').fill('1');
 await preview.click();
 await expect(panel.getByText('Support (priority 1)',{exact:true})).toBeVisible();
 await expect(panel.getByText(email,{exact:true})).toBeVisible();
 assert.ok(await owner.page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'policy editor fits a 390px viewport');
 await successfulAction(owner.page,'/api/auth/factors/password/publish',publish);
 await panel.getByText('Published policy assignments',{exact:true}).click();
 await expect(panel.getByText('Support (priority 1)',{exact:true})).toBeVisible();

 await worker.page.reload();
 const passwordPanel=worker.page.getByRole('region',{name:'Password',exact:true});
 await expect(passwordPanel).toContainText('at least 16 characters');
 const password='example-SyntheticLong!123';
 await passwordPanel.getByLabel('New password').fill(password);
 await successfulAction(worker.page,'/api/auth/factors/password/set',passwordPanel.getByRole('button',{name:'Set password'}));
 await expect(passwordPanel.getByRole('button',{name:'Change password'})).toBeVisible();

 await worker.context.clearCookies();
 await worker.page.goto(app.origin+'/signin?returnTo=%2Fapp%2Fmethods');
 await worker.page.getByText('Use a password',{exact:true}).click();
 await worker.page.getByLabel('Work email address').fill(email);
 await worker.page.getByLabel('Password',{exact:true}).fill(password);
 await successfulAction(worker.page,'/auth/identity/password',worker.page.getByRole('button',{name:'Sign in with password'}));
 await expect(worker.page).toHaveURL(app.origin+'/app/methods');
 assert.deepEqual((await (await worker.context.request.get(app.origin+'/api/auth/me')).json()).user.amr,['dev','pwd']);

 await worker.context.clearCookies();
 await post(worker,'/auth/identity/password',{email,password:'WrongSynthetic'},403);
 await worker.page.goto(app.origin+'/signin?returnTo=%2Fapp%2Fmethods');
 await worker.page.getByText('Use a password',{exact:true}).click();
 await worker.page.getByLabel('Work email address').fill(email);
 await worker.page.getByLabel('Password',{exact:true}).fill(password);
 await worker.page.getByRole('button',{name:'Sign in with password'}).click();
 await expect(worker.page.getByRole('alert')).toHaveText(/Password sign-in failed/);
 await successfulAction(worker.page,'/auth/identity/passkeys/authenticate/verify',worker.page.getByRole('button',{name:'Continue with a passkey'}));
 await expect(worker.page.getByRole('region',{name:'Password',exact:true})).toContainText('Password sign-in is locked until');
}
