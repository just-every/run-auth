import {terraformJourney} from './helpers/terraform-journey.mjs';
import {hookServer} from '../auth/hooks-server.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {createServer} from 'node:http';
import {chromium,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import {SAML} from '@node-saml/node-saml';
import * as oidc from 'openid-client';
import {openApp} from './runtime.mjs';
import {spCredentials} from '../auth/saml-helpers.mjs';
import {captureViews} from './helpers/capture-views.mjs';

const views=[[1440,'light'],[1440,'dark'],[390,'light'],[390,'dark']];
const EMPLOYEE='erin@northwind.example.com';

// A company app at the far edge: a real SAML service provider on its own port.
async function serviceProvider(t,authOrigin) {
 const sp=await spCredentials('expenses.localhost');let saml;
 const server=createServer(async(req,res)=>{
  let body='';for await(const chunk of req)body+=chunk;
  if(req.url==='/login'){res.writeHead(302,{location:await saml.getAuthorizeUrlAsync('',undefined,{})});return res.end();}
  if(req.url==='/acs'&&req.method==='POST') {
   try {const {profile}=await saml.validatePostResponseAsync(Object.fromEntries(new URLSearchParams(body)));res.writeHead(200,{'content-type':'text/html'});res.end(`<!doctype html><title>Expenses</title><h1>Signed in as ${profile.email} (${profile.role})</h1><p>Cost center ${profile.cost_center??'none'}</p>`);}
   catch(error){res.writeHead(403,{'content-type':'text/plain'});res.end('Refused: '+error.message);}
   return;
  }
  res.writeHead(404);res.end();
 });
 await new Promise(done=>server.listen(0,'127.0.0.1',done));t.after(()=>new Promise(done=>server.close(done)));
 const origin=`http://localhost:${server.address().port}`;
 const metadata=await (await fetch(authOrigin+'/saml/metadata')).text();
 const idpCert=[...metadata.matchAll(/<ds:X509Certificate>([^<]+)</g)].map(m=>m[1]);
 saml=new SAML({entryPoint:authOrigin+'/saml/sso',issuer:origin,audience:origin,callbackUrl:origin+'/acs',idpCert,idpIssuer:authOrigin+'/saml/metadata',privateKey:sp.key,publicCert:sp.cert,signatureAlgorithm:'sha256',digestAlgorithm:'sha256',identifierFormat:null,disableRequestedAuthnContext:true,wantAssertionsSigned:true,wantAuthnResponseSigned:true});
 return {origin,metadata:saml.generateServiceProviderMetadata(null,sp.cert)};
}

// An OpenID Connect app at the far edge: openid-client as a real relying party.
async function relyingParty(t,authOrigin) {
 let config,pending;const rp={};
 const server=createServer(async(req,res)=>{
  const url=new URL(req.url,rp.origin);
  if(url.pathname==='/start') {
   config??=await oidc.discovery(new URL(authOrigin),rp.clientId,{},oidc.ClientSecretBasic(rp.secret),{execute:[oidc.allowInsecureRequests]});
   pending={verifier:oidc.randomPKCECodeVerifier(),state:oidc.randomState(),nonce:oidc.randomNonce()};
   res.writeHead(302,{location:oidc.buildAuthorizationUrl(config,{redirect_uri:rp.origin+'/cb',scope:'openid email profile',code_challenge:await oidc.calculatePKCECodeChallenge(pending.verifier),code_challenge_method:'S256',state:pending.state,nonce:pending.nonce}).href});return res.end();
  }
  if(url.pathname==='/cb') {
   res.writeHead(200,{'content-type':'text/html'});
   if(url.searchParams.get('error'))return res.end(`<!doctype html><title>Wiki</title><h1>Refused: ${url.searchParams.get('error')}</h1>`);
   // A fresh install signs only with keys published five minutes earlier, so this
   // journey checks the authorization response; tests/auth/oidc-apps.test.mjs redeems codes.
   const ok=url.searchParams.get('iss')===authOrigin&&url.searchParams.get('state')===pending.state&&/^[A-Za-z0-9_-]{43}$/.test(url.searchParams.get('code')||'');
   return res.end(`<!doctype html><title>Wiki</title><h1>${ok?'Authorization code received from Auth':'Unexpected response'}</h1>`);
  }
  res.writeHead(404);res.end();
 });
 await new Promise(done=>server.listen(0,'127.0.0.1',done));t.after(()=>new Promise(done=>server.close(done)));
 rp.origin=`http://localhost:${server.address().port}`;
 return rp;
}

test("Company apps enforce SAML, OIDC and password-worker assignments at desktop and mobile",async t=>{
 t.diagnostic("company apps journey: the owner adds a SAML app from its metadata, an OpenID Connect app, a group and assignments; an employee signs in through Auth, and loses both when removed, at desktop/mobile in both themes");
 await checkCompanyAppLaunches(t);
 t.diagnostic("workforce web password: a group member opens an assigned app, keeps passkey access during lockout, and password proof cannot administer");
 await checkPasswordWorkerLaunch(t);
});

async function checkCompanyAppLaunches(t) {
 const edge=await hookServer(t),app=await openApp({outboundService:edge.fetch});t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic','--no-sandbox'],executablePath:process.env.AUTH_CHROMIUM||undefined});t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:1440,height:1000}}),page=await context.newPage();
 const cdp=await context.newCDPSession(page);await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 const directory=process.env.AUTH_SCREENSHOTS||'test-results/auth-journeys';await mkdir(directory,{recursive:true});
 page.on('dialog',dialog=>dialog.accept());
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const shoot=async(target,name)=>captureViews({page:target,views,errors,capture:async(target,width,theme)=>{
  await expect(target.locator('h1')).toBeVisible();
  const results=await new AxeBuilder({page:target}).analyze();
  assert.deepEqual(results.violations.filter(v=>['serious','critical'].includes(v.impact)).map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)})),[],`${width} ${theme} ${name}`);
  assert.ok(await target.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${name} fits ${width}px`);
  await target.screenshot({path:join(directory,`company-apps-${name}-${width}-${theme}.png`),fullPage:true});
 }});

 // Owner: browser email link, setup, hardware passkey.
 await page.goto(app.origin+'/signin?returnTo=%2Fsetup');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 await page.goto((await app.link()).href);await page.getByRole('button',{name:'Continue to Auth'}).click();await expect(page).toHaveURL(app.origin+'/setup');
 await page.getByRole('checkbox').check();await page.getByRole('button',{name:'Finish setup'}).click();await expect(page).toHaveURL(app.origin+'/app');
 await page.goto(app.origin+'/app/methods');
 const registered=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify'));
 await page.getByRole('button',{name:'Register a passkey'}).click();assert.equal((await registered).status(),200);await page.waitForTimeout(500);

 await terraformJourney({app,context,page,t,shoot});

 // An employee, invited and signed in from their own browser.
 assert.equal((await context.request.post(app.origin+'/api/auth/people/invite',{data:{email:EMPLOYEE,name:'Erin Example'},headers:{origin:app.origin}})).status(),201);
 const employee=await browser.newContext(),employeePage=await employee.newPage();await employeePage.clock.install({time:new Date()});
 assert.equal((await employee.request.post(app.origin+'/auth/identity/email/request',{data:{email:EMPLOYEE},headers:{origin:app.origin}})).status(),202);
 const link=await app.link();assert.equal((await employee.request.post(app.origin+'/auth/identity/email/confirm',{data:{token:link.searchParams.get('token')},headers:{origin:app.origin}})).status(),200);

 // The employee can confirm requests with their own passkey.
 const employeeCdp=await employee.newCDPSession(employeePage);await employeeCdp.send('WebAuthn.enable');
 await employeeCdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await employeePage.goto(app.origin+'/app/methods');
 const employeeRegistered=employeePage.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify')),employeeLoaded=employeePage.waitForEvent('load');
 await employeePage.getByRole('button',{name:'Register a passkey'}).click();assert.equal((await employeeRegistered).status(),200);await employeeLoaded;

 // The app's own metadata, pasted on the Apps page.
 const sp=await serviceProvider(t,app.origin);
 await page.goto(app.origin+'/app/apps');
 const catalogResponse=await context.request.get(app.origin+'/api/auth/company-apps');assert.equal(catalogResponse.status(),200);
 const {catalog}=await catalogResponse.json(),slack=catalog.find(recipe=>recipe.id==='slack'),slackRecipe=page.locator('[data-catalog-recipe="slack"]');
 await expect(slackRecipe.getByText(slack.verificationStatus,{exact:true})).toBeVisible();
 await expect(slackRecipe.locator('time')).toHaveCount(slack.verifiedAt===null?0:1);
 const catalogForm=page.locator('form[action="/api/auth/catalog/add"]');
 await catalogForm.getByLabel('App',{exact:true}).selectOption('slack');
 await expect(catalogForm.locator('option:checked')).toHaveText(`Slack · ${slack.verificationStatus}`);
 const create=page.locator('form[action="/api/auth/company-apps/create"]');
 await create.getByLabel('Name',{exact:true}).fill('Expenses');await create.getByLabel('Service provider metadata').fill(sp.metadata);await create.getByLabel('Sign',{exact:true}).selectOption('both');await create.getByLabel(/^Attributes/).fill('email=email\nrole=role');
 await create.getByLabel('Let people open it from Auth').check();
 await create.getByRole('button',{name:'Add app'}).click();
 await expect(page.getByRole('heading',{name:'Expenses'})).toBeVisible();
 await page.getByLabel('Group name').fill('Finance');await page.getByRole('button',{name:'Create group'}).click();
 const groupRow=()=>page.locator('section[aria-labelledby="groups-heading"] .data-row',{hasText:'Finance'}),finance=groupRow();await expect(finance).toBeVisible();
 await finance.getByLabel('Add by email').fill(EMPLOYEE);await finance.getByRole('button',{name:'Add',exact:true}).click();
 await expect(page.locator('.data-row',{hasText:EMPLOYEE}).first()).toBeVisible();
 const assign=page.locator('form[data-assign]').first();
 await assign.getByLabel('Give access to').selectOption({label:'Group: Finance'});await assign.getByLabel('App role (optional)').fill('approver');await assign.getByRole('button',{name:'Assign'}).click();
 await expect(page.locator('.data-row',{hasText:'role approver'})).toBeVisible();
 // A bookmark is configured through the administrator form and carries no SSO.
 const bookmarkForm=page.locator('form[action="/api/auth/bookmarks/create"]');
 await bookmarkForm.getByLabel('Bookmark name',{exact:true}).fill('Team handbook');
 await bookmarkForm.getByLabel('Bookmark URL',{exact:true}).fill('https://handbook.example.com/start');
 await bookmarkForm.getByLabel('Bookmark group',{exact:true}).selectOption({label:'Finance'});
 await bookmarkForm.getByRole('button',{name:'Add bookmark'}).click();
 await expect(page.locator('section[aria-labelledby="bookmarks-heading"]')).toContainText('Team handbook');
 // Preview and save computed mappings in the existing app setup panel.
 const expenses=page.locator('section[aria-labelledby^="company-app-"]',{has:page.getByRole('heading',{name:'Expenses',exact:true})});
 // Preview and publish a network zone in Apps, see the refusal in Activity, then clear it.
 const network=expenses.locator('details').filter({has:page.locator('[data-network-zone]')});
 await network.locator('summary').click();
 const zone=network.locator('[data-network-zone]'),ranges=zone.getByLabel(/^Allowed IPv4/);
 const sample=zone.getByLabel('Sample IP address (optional)');
 const previewZone=zone.getByRole('button',{name:'Preview network zone'}),publishZone=zone.getByRole('button',{name:'Publish network zone'});
 await ranges.fill('192.0.2.0/24');await sample.fill('198.51.100.10');
 await previewZone.click();
 await expect(zone.getByRole('status')).toContainText('Draft: Denied (Outside the allowed networks)');
 await sample.fill('192.0.2.10');await expect(publishZone).toBeDisabled();
 await previewZone.click();await expect(zone.getByRole('status')).toContainText('Draft: Allowed (192.0.2.0/24)');
 await publishZone.click();await expect(network.locator('summary')).toContainText('1 allowed range');
 await employeePage.goto(sp.origin+'/login');
 await expect(employeePage.getByRole('heading',{name:'This network cannot open the app'})).toBeVisible();
 await page.goto(app.origin+'/app/activity?event=app_network_zone_decision');
 const deniedZone=page.locator('.activity-row',{hasText:'App Network Zone Decision'}).first();
 await expect(deniedZone).toContainText('Matched Rule: Default deny');await expect(deniedZone).toContainText('Client address unverified');
 await page.goto(app.origin+'/app/apps');await network.locator('summary').click();
 await expect(ranges).toHaveValue('192.0.2.0/24');await ranges.fill('');
 await previewZone.click();await expect(zone.getByRole('status')).toContainText('Draft: Allowed (No network restriction)');
 await publishZone.click();await expect(network.locator('summary')).toContainText('Unrestricted');

 await expenses.locator('[data-mapping] summary').click();
 const mapping=expenses.locator('[data-mapping-form]');
 const program={language:1,nameId:{expression:{op:'lower',args:[{op:'concat',args:[{field:'first_name'},'.',{field:'last_name'}]}]},unique:true},saml:{role:{op:'if',args:[{op:'inGroup',args:['Finance']},'approver','reader']}}};
 await mapping.getByLabel('Mapping expressions (JSON)').fill(JSON.stringify(program,null,2));
 await mapping.getByLabel('Preview people').selectOption([{label:EMPLOYEE},{label:app.vars.OWNER_EMAIL}]);
 await mapping.getByRole('button',{name:'Preview mapping'}).click();
 await expect(mapping.locator('[data-mapping-result]')).toContainText('erin.example');
 await expect(mapping.getByRole('button',{name:'Save mapping'})).toBeEnabled();
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});await mapping.scrollIntoViewIfNeeded();await page.screenshot({path:join(directory,`company-apps-mapping-preview-${width}.png`)});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));}
 await mapping.getByRole('button',{name:'Save mapping'}).click();
 await expect(expenses.locator('[data-mapping] summary')).toContainText('version 1');
 await shoot(page,'apps');


 // Configure a signed SAML hook through the same real app setup form.
 const hooks=page.locator('section[aria-labelledby="inline-hooks-heading"]'),hookForm=hooks.locator('[data-hook-register]');
 await hookForm.getByLabel('Hook point').selectOption('saml');
 await hookForm.getByLabel('App scope (token or SAML only)').selectOption({label:'Expenses (SAML)'});
 await hookForm.getByLabel('Allowed output fields (comma separated)').fill('cost_center');
 await hookForm.getByLabel('Hook HTTPS endpoint').fill('https://private.example.com/saml');
 await hookForm.getByRole('button',{name:'Register hook'}).click();
 await expect(page.locator('[data-auth-status]')).toContainText('resolves only to public addresses');
 await hookForm.getByLabel('Hook HTTPS endpoint').fill('https://hooks.example.com/saml');
 await hookForm.getByRole('button',{name:'Register hook'}).click();
 await expect(page.locator('[data-auth-status]')).toContainText('Signing secret, shown once');
 await page.reload();await expect(hooks.locator('.data-row')).toContainText('cost_center');
 for(const width of [1440,390]){await page.setViewportSize({width,height:1100});await hooks.evaluate(el=>el.scrollIntoView({block:'start'}));await page.screenshot({path:join(directory,`company-apps-hooks-${width}.png`)});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));}
 await page.setViewportSize({width:1440,height:1000});
 // The employee opens the app: it asks Auth, Auth answers in the browser, the app signs them in.
 await employeePage.goto(sp.origin+'/login');
 await expect(employeePage.getByRole('heading',{name:`Signed in as ${EMPLOYEE} (approver)`})).toBeVisible();await expect(employeePage.getByText('Cost center CC-42')).toBeVisible();
 await hooks.getByRole('button',{name:'Stop hook'}).click();await expect(hooks.getByText('No inline hooks yet.')).toBeVisible();
 for(const width of [1440,390]){await page.setViewportSize({width,height:1100});await hooks.evaluate(el=>el.scrollIntoView({block:'start'}));await page.screenshot({path:join(directory,`company-apps-hooks-stopped-${width}.png`)});}
 await page.goto(app.origin+'/app/activity');
 await expect(page.locator('.activity-row',{hasText:'Inline Hook Called'}).first()).toContainText('Latency:');
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});await page.screenshot({path:join(directory,`company-apps-hook-activity-${width}.png`)});}
 await page.goto(app.origin+'/app/apps');
 // An OpenID Connect app registered on the same page; its secret is shown once.
 const rp=await relyingParty(t,app.origin);
 const register=page.locator('form[action="/api/auth/oidc-apps/create"]');
 await register.getByLabel('App name').fill('Wiki');await register.getByLabel('Redirect URIs (one per line)').fill(rp.origin+'/cb');await register.getByLabel('App sign-in URL (optional)').fill(rp.origin+'/start');
 await register.getByRole('button',{name:'Add app'}).click();
 const shown=page.locator('[data-auth-status]');await expect(shown).toContainText('Client secret, shown once');
 [,rp.clientId,rp.secret]=(await shown.textContent()).match(/Client ID (\S+)\. Client secret, shown once: (\S+)/);
 await page.reload();
 const wiki=page.locator('section',{has:page.getByRole('heading',{name:'Wiki'})});
 await wiki.locator('form[data-assign]').getByLabel('Give access to').selectOption({label:'Group: Finance'});await wiki.getByRole('button',{name:'Assign'}).click();
 await expect(page.locator('section',{has:page.getByRole('heading',{name:'Wiki'})}).locator('.data-row',{hasText:'Finance'})).toBeVisible();
 await employeePage.goto(rp.origin+'/start');
 await expect(employeePage.getByRole('heading',{name:'Authorization code received from Auth'})).toBeVisible();
 const archiveResponse=await context.request.post(app.origin+'/api/auth/company-apps/create',{data:{name:'Archive',entityId:'https://archive.example.com',acsUrl:'https://archive.example.com/acs'},headers:{origin:app.origin}});assert.equal(archiveResponse.status(),201);
 const archive=await archiveResponse.json(),ownerModel=await (await context.request.get(app.origin+'/api/auth/me')).json();
 assert.equal((await context.request.post(app.origin+'/api/auth/requests/policy',{data:{appId:archive.id,deciderId:ownerModel.user.id,maxDurationMs:60000},headers:{origin:app.origin}})).status(),200);
 await employeePage.goto(app.origin+'/app/account');await expect(employeePage.getByRole('heading',{name:'Your apps'})).toBeVisible();
 const tiles=employeePage.locator('[data-launcher-tile]'),handbook=tiles.filter({hasText:'Team handbook'}),expenseTile=tiles.filter({hasText:'Expenses'});
 await expect(tiles).toHaveCount(4);await expect(handbook).toContainText('No credentials');
 await employeePage.getByLabel('Search your apps').fill('HANDBOOK');await expect(employeePage.locator('[data-launcher-tile]:visible')).toHaveCount(1);
 await employeePage.getByLabel('Search your apps').fill('missing');await expect(employeePage.locator('[data-launcher-empty]')).toBeVisible();
 await employeePage.getByLabel('Search your apps').fill('');
 await handbook.getByRole('button',{name:'Add favorite',exact:true}).click();await expect(handbook.getByRole('button',{name:'Remove favorite'})).toBeVisible();
 await employeePage.getByLabel('Show apps').selectOption('favorites');await expect(employeePage.locator('[data-launcher-tile]:visible')).toHaveCount(1);
 const bookmarkURL=await handbook.getByRole('link',{name:'Open',exact:true}).getAttribute('href');
 const bookmarkOpened=await employee.request.get(app.origin+bookmarkURL,{maxRedirects:0});assert.equal(bookmarkOpened.status(),303);assert.equal(bookmarkOpened.headers().location,'https://handbook.example.com/start');assert.equal(bookmarkOpened.headers()['set-cookie'],undefined);
 await employeePage.reload();await employeePage.getByLabel('Show apps').selectOption('recent');await expect(employeePage.locator('[data-launcher-tile]:visible')).toHaveCount(1);await expect(handbook).toContainText('Recently opened');
 await employeePage.getByLabel('Show apps').selectOption('all');
 await expenseTile.getByRole('button',{name:'Add favorite',exact:true}).click();await expect(expenseTile.getByRole('button',{name:'Remove favorite'})).toBeVisible();
 await expenseTile.getByRole('link',{name:'Open',exact:true}).click();await expect(employeePage.getByRole('heading',{name:`Signed in as ${EMPLOYEE} (approver)`})).toBeVisible();
 await employeePage.goto(app.origin+'/app/account');
 await employeePage.locator('[data-launcher-tile]',{hasText:'Wiki'}).getByRole('link',{name:'Open',exact:true}).click();await expect(employeePage.getByRole('heading',{name:'Authorization code received from Auth'})).toBeVisible();
 await employeePage.goto(app.origin+'/app/account');
 const ownerLauncher=await context.request.get(app.origin+'/api/auth/launcher');assert.equal((await ownerLauncher.json()).apps.some(a=>a.name==='Team handbook'),false);
 const requestTile=tiles.filter({hasText:'Archive'});await expect(requestTile.getByRole('link',{name:'Open',exact:true})).toHaveCount(0);
 await requestTile.getByRole('link',{name:'Request access',exact:true}).click();
 await expect(employeePage.locator('[data-access-request-create] select[name="appId"]')).toHaveValue(archive.id);
 await expect(employeePage.getByRole('button',{name:'Request temporary access with passkey'})).toBeVisible();
 const requestForm=employeePage.locator('[data-access-form="request-create"]');
 await requestForm.getByLabel('Purpose',{exact:true}).fill('Read archived project records');await requestForm.getByLabel('Duration in minutes').fill('1');
 let loaded=employeePage.waitForEvent('load');await requestForm.getByRole('button',{name:'Request temporary access with passkey'}).click();await loaded;
 await page.goto(app.origin+'/app/account');
 const approval=page.locator('[data-access-decision="request"]');
 await approval.getByLabel('Decision reason').fill('One minute to read the project archive');
 loaded=page.waitForEvent('load');await approval.getByRole('button',{name:'Approve request with passkey'}).click();await loaded;
 const approved=(await (await employee.request.get(app.origin+'/api/auth/requests')).json()).requests.find(r=>r.app_id===archive.id);assert.equal(approved.state,'approved');
 await employeePage.reload();await requestTile.getByRole('button',{name:'Add favorite',exact:true}).click();await expect(requestTile.getByRole('button',{name:'Remove favorite'})).toBeVisible();
 const theme=employeePage.getByRole('button',{name:'Color theme'});
 await employeePage.clock.pauseAt(await employeePage.evaluate(()=>Date.now()+1000));await theme.hover();
 await employeePage.clock.runFor(150);assert.equal(await employeePage.getByRole('tooltip').isVisible(),false);
 await employeePage.clock.runFor(200);await expect(employeePage.getByRole('tooltip')).toHaveText('Color theme');
 await employeePage.mouse.move(0,0);await expect(employeePage.getByRole('tooltip')).toBeHidden();await theme.focus();assert.equal(await employeePage.getByRole('tooltip').isVisible(),true);await theme.blur();await employeePage.clock.resume();
 await shoot(employeePage,'launcher');

 // Expiry is enforced on the real server clock, without a maintenance trigger.
 await employeePage.waitForTimeout(Math.max(0,approved.expires_at-Date.now()+100));await employeePage.reload();
 await expect(requestTile).toContainText('Temporary access expired');
 await expect(requestTile.getByRole('link',{name:'Open',exact:true})).toHaveCount(0);
 await expect(requestTile.getByRole('button',{name:'Remove favorite'})).toBeVisible();
 await shoot(employeePage,'launcher-expired');
 await requestTile.getByRole('button',{name:'Remove favorite'}).click();
 await expect(requestTile.getByRole('button',{name:'Remove favorite'})).toHaveCount(0);
 await employeePage.reload();await expect(requestTile.getByRole('button',{name:'Remove favorite'})).toHaveCount(0);
 await requestTile.getByRole('link',{name:'Request access',exact:true}).click();
 await expect(requestForm.locator('[name="appId"]')).toHaveValue(archive.id);
 await requestForm.getByLabel('Purpose',{exact:true}).fill('Request a new access period after expiry');
 loaded=employeePage.waitForEvent('load');await requestForm.getByRole('button',{name:'Request temporary access with passkey'}).click();await loaded;
 const requests=(await (await employee.request.get(app.origin+'/api/auth/requests')).json()).requests.filter(r=>r.app_id===archive.id);
 assert.deepEqual(requests.map(r=>r.state).sort(),['approved','pending'],'renewal awaits a separate decision and keeps the expired receipt');
 await expect(requestTile).toContainText('Temporary access expired');
 assert.equal((await employee.request.get(app.origin+'/api/auth/launcher/open?id='+archive.id,{maxRedirects:0})).status(),403);

 // Removed from the group: Auth refuses the next sign-in to the app.
 await page.goto(app.origin+'/app/apps');
 await groupRow().getByRole('button',{name:`Remove ${EMPLOYEE}`}).click();
 await expect(groupRow().getByText('No members')).toBeVisible();
 await employeePage.goto(app.origin+'/app/account');await expect(employeePage.locator('[data-launcher-tile]')).toHaveCount(1);await expect(employeePage.locator('[data-launcher-tile]')).toContainText('Archive');
 assert.equal((await employee.request.get(app.origin+bookmarkURL,{maxRedirects:0})).status(),403);
 await employeePage.goto(sp.origin+'/login');
 await expect(employeePage.getByRole('heading',{name:'You are not assigned to this app'})).toBeVisible();
 await employeePage.goto(rp.origin+'/start');await expect(employeePage.getByRole('heading',{name:'Refused: access_denied'})).toBeVisible();
 await employee.close();
 assert.deepEqual(errors,[],'no browser runtime errors');
}

async function checkPasswordWorkerLaunch(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const post=(context,path,data={})=>context.request.post(app.origin+path,{data,headers:{origin:app.origin}});
 async function read(response,status=200) {
  assert.equal(response.status(),status,await response.text());
  return response.json();
 }
 async function newBrowser() {
  const context=await browser.newContext(),page=await context.newPage(),cdp=await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  return {context,page};
 }
 async function confirmEmail(context,email) {
  await read(await post(context,'/auth/identity/email/request',{email}),202);
  const link=await app.link();
  await read(await post(context,'/auth/identity/email/confirm',{token:link.searchParams.get('token')}));
 }
 async function submit(page,button,path,status=200) {
  const response=page.waitForResponse(result=>new URL(result.url()).pathname===path&&result.request().method()==='POST');
  await button.click();
  const result=await response;
  assert.equal(result.status(),status,path);
 }
 async function enrollPasskey(page) {
  await page.goto(app.origin+'/app/methods');
  await Promise.all([
   page.waitForEvent('load'),
   submit(page,page.getByRole('button',{name:'Register a passkey'}),'/auth/identity/passkeys/register/verify'),
  ]);
 }

 const owner=await newBrowser(),employee=await newBrowser(),signedOut=await browser.newContext();
 const publicPage=await signedOut.newPage();
 await publicPage.goto(app.origin+'/signin');
 await expect(publicPage.getByText('Use a password',{exact:true})).toHaveCount(0);
 await confirmEmail(owner.context,app.vars.OWNER_EMAIL);
 await owner.page.goto(app.origin+'/setup');
 await owner.page.getByRole('checkbox').check();
 await owner.page.getByRole('button',{name:'Finish setup'}).click();
 await expect(owner.page).toHaveURL(app.origin+'/app');
 await enrollPasskey(owner.page);

 const command=(path,data,status)=>post(owner.context,'/api/auth/'+path,data).then(response=>read(response,status));
 await command('people/invite',{email:EMPLOYEE,name:'Erin Example'},201);
 const pilot=await command('groups/create',{name:'Finance pilot'},201);
 await command('groups/create',{name:'Other workers'},201);
 for(const email of [EMPLOYEE,app.vars.OWNER_EMAIL])await command('groups/add',{groupId:pilot.id,email});

 const sp=await serviceProvider(t,app.origin);
 const expenses=await command('company-apps/create',{name:'Expenses',metadata:sp.metadata,sign:'both',attributes:'email=email\nrole=role',idpInitiated:true},201);
 await command('company-apps/assign',{appId:expenses.id,principalType:'group',principalId:pilot.id,role:'approver'});

 await owner.page.goto(app.origin+'/app/methods');
 const settings=owner.page.getByRole('region',{name:'Web password sign-in'});
 const pilotRow=settings.locator('.data-row').filter({hasText:'Finance pilot'});
 await submit(owner.page,pilotRow.getByRole('button',{name:'Enable password sign-in'}),'/api/auth/factors/password/group');
 await expect(pilotRow.getByRole('button',{name:'Disable password sign-in'})).toBeVisible();
 await expect(settings.locator('.data-row').filter({hasText:'Other workers'})).toContainText('Off');

 const password='synthetic-auth-browser-password';
 async function setPassword(page) {
  await page.goto(app.origin+'/app');
  const panel=page.getByRole('region',{name:'Web password',exact:true});
  await panel.getByLabel('New password',{exact:true}).fill(password);
  await panel.getByLabel('Confirm new password').fill(password);
  await submit(page,panel.getByRole('button',{name:'Set password'}),'/api/auth/factors/password/set');
  await expect(panel).toContainText('Your web sign-in password is set.');
 }
 async function passwordLogin(page,email,value,status=200) {
  await page.getByText('Use a password',{exact:true}).click();
  await page.getByLabel('Work email address').fill(email);
  await page.getByLabel('Password',{exact:true}).fill(value);
  await submit(page,page.getByRole('button',{name:'Sign in with password'}),'/auth/identity/password',status);
 }
 async function openExpenses(page) {
  const tile=page.locator('[data-launcher-tile]').filter({hasText:'Expenses'});
  await tile.getByRole('link',{name:'Open'}).click();
  await expect(page.getByRole('heading',{name:`Signed in as ${EMPLOYEE} (approver)`})).toBeVisible();
  await expect(page).toHaveURL(sp.origin+'/acs');
 }

 await confirmEmail(employee.context,EMPLOYEE);
 await enrollPasskey(employee.page);
 await setPassword(employee.page);
 await read(await post(employee.context,'/api/auth/signout'));
 await employee.page.goto(app.origin+'/signin?returnTo=%2Fapp');
 await passwordLogin(employee.page,EMPLOYEE,password);
 await expect(employee.page).toHaveURL(app.origin+'/app');
 await expect(employee.page.locator('.field').filter({hasText:'This session used'})).toContainText('Password');
 await openExpenses(employee.page);

 await command('factors/policy',{appId:expenses.id,method:'passkey',maxAgeSeconds:300});
 const insufficient=await employee.context.request.get(app.origin+'/saml/launch/'+expenses.id);
 assert.equal(insufficient.status(),400);
 assert.match(await insufficient.text(),/factor_step_up_required/);
 await read(await post(employee.context,'/api/auth/signout'));
 await employee.page.goto(app.origin+'/signin?returnTo=%2Fapp');
 await passwordLogin(employee.page,EMPLOYEE,'synthetic-incorrect-password',403);
 const button=employee.page.getByRole('button',{name:'Sign in with password'});
 for(let i=1;i<10;i++)await submit(employee.page,button,'/auth/identity/password',403);
 await employee.page.getByLabel('Password',{exact:true}).fill(password);
 await submit(employee.page,button,'/auth/identity/password',403);
 await expect(employee.page.getByRole('alert')).toContainText('Password sign-in was refused');
 await submit(employee.page,employee.page.getByRole('button',{name:'Continue with a passkey'}),'/auth/identity/passkeys/authenticate/verify');
 await expect(employee.page.getByRole('region',{name:'Web password',exact:true})).toContainText('Password sign-in is locked');
 await openExpenses(employee.page);

 // The owner has genuine administrative authority with a passkey. A password
 // session for the same owner cannot open People or write the password policy.
 await setPassword(owner.page);
 await publicPage.goto(app.origin+'/signin?returnTo=%2Fapp');
 await passwordLogin(publicPage,app.vars.OWNER_EMAIL,password);
 await expect(publicPage.getByText('Administrator access is paused.')).toBeVisible();
 assert.equal((await publicPage.goto(app.origin+'/app/people')).status(),403);
 const blocked=await post(signedOut,'/api/auth/factors/password/group',{groupId:pilot.id,enabled:false});
 assert.equal((await read(blocked,403)).error,'passkey_admin_required');
 assert.equal((await owner.context.request.get(app.origin+'/api/auth/people')).status(),200);
}
