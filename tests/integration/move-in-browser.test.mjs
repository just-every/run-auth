import {sourceSetupJourney,sourceFreshnessEdge} from './helpers/source-setup-journey.mjs';
import {campaignProviderEdge,campaignJourney} from './helpers/campaign-journey.mjs';
import {hookServer} from '../auth/hooks-server.mjs';
import {migrationJourney} from './helpers/migration-journey.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {cp,mkdir,readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {chromium,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import {openApp} from './runtime.mjs';

const exportFile=fileURLToPath(new URL('../fixtures/move-in/google-30.json',import.meta.url));
const oktaExport=fileURLToPath(new URL('../fixtures/move-in/okta-user-accounts.csv',import.meta.url));
const oktaBundle=fileURLToPath(new URL('../fixtures/move-in/okta-migration.json',import.meta.url));
const views=[[1440,'light'],[1440,'dark'],[390,'light'],[390,'dark']];

const assertAccessible=async(page,label)=>{const results=await new AxeBuilder({page}).analyze();assert.deepEqual(results.violations.filter(v=>['serious','critical'].includes(v.impact)).map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)})),[],label);};

async function ownerBrowser(t) {
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic','--no-sandbox'],executablePath:process.env.AUTH_CHROMIUM||undefined});t.after(()=>browser.close());
 const context=await browser.newContext({viewport:{width:1440,height:1000}}),page=await context.newPage();
 const cdp=await context.newCDPSession(page);await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 return {browser,context,page};
}

async function enrollOwner(app,page) {
 // First owner: browser email link, setup, hardware passkey (as the main journey).
 await page.goto(app.origin+'/signin?returnTo=%2Fsetup');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 await page.goto((await app.link()).href);await page.getByRole('button',{name:'Continue to Auth'}).click();await expect(page).toHaveURL(app.origin+'/setup');
 await page.getByRole('checkbox').check();await page.getByRole('button',{name:'Finish setup'}).click();await expect(page).toHaveURL(app.origin+'/app');
 await page.goto(app.origin+'/app/methods');
 const registered=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify'));
 await page.getByRole('button',{name:'Register a passkey'}).click();assert.equal((await registered).status(),200);await page.waitForTimeout(500);
}

const outbox=async app=>(await(await app.get('/__dev/outbox',{'x-rer-dev-key':app.vars.RER_DEV_KEY})).text()).match(/href="\/__dev\/outbox\?message=/g)?.length??0;

test("Move people in reviews Google, SAP and both Okta exports through the browser",async t=>{
 t.diagnostic("Okta User Accounts CSV uploads and admits a reviewed person without sending mail");
 await reviewOktaCsvBrowser(t);
 t.diagnostic("move-in journey: stage a 30-person Google export, review, admit, invite and undo at desktop and mobile in both themes");
 await reviewGoogleAndSapBrowser(t);
 t.diagnostic("Okta migration bundle previews group and app mappings at desktop and mobile");
 await reviewOktaBundleBrowser(t);
});

async function reviewOktaCsvBrowser(t) {
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const {context,page}=await ownerBrowser(t);await enrollOwner(app,page);
 await page.goto(app.origin+'/app/people');
 await page.getByRole('link',{name:'Move people in'}).click();
 await page.getByLabel('Export file').setInputFiles(oktaExport);
 await page.getByLabel('Exported on').fill('2026-11-30');
 const upload=page.waitForResponse(response=>response.url().endsWith('/api/auth/move-in/stage'));
 await page.getByRole('button',{name:'Stage file'}).click();
 assert.equal((await upload).status(),201);
 await expect(page).toHaveURL(/\/app\/move-in\?batch=/);
 await expect(page.getByText(/discards the original status text.*status-change date/)).toBeVisible();
 const review=page.getByRole('region',{name:'Staged people table'});
 await expect(review.locator('[data-move-in-row]')).toHaveCount(15);
 await expect(review.getByRole('checkbox',{name:'Admit Noah Wilson'})).not.toBeChecked();
 await expect(review.getByRole('checkbox',{name:'Admit Tobias Fischer'})).not.toBeChecked();
 await expect(review.getByText('Active status unconfirmed')).toHaveCount(2);
 await expect(review.getByRole('checkbox',{name:'Admit Élodie Dubois'})).not.toBeChecked();
 const silvia=review.getByRole('checkbox',{name:'Admit Silvia "Sil" Moreno, Jr.'});
 await expect(silvia).toBeChecked();
 for(const checkbox of await review.locator('input[name=rows]:enabled').all())await checkbox.uncheck();
 await silvia.check();
 const oktaMail=await outbox(app);
 await page.getByRole('button',{name:'Admit selected'}).click();
 await expect(review.locator('[data-row-status=admitted]')).toHaveCount(1);
 const oktaPeople=await(await context.request.get(app.origin+'/api/auth/people')).json();
 assert.ok(oktaPeople.some(person=>person.email==='silvia.moreno@northwind.example.com'&&person.role==='member'&&person.status==='invited'));
 assert.equal(await outbox(app),oktaMail,'Okta CSV admission sends no mail');
}

async function reviewGoogleAndSapBrowser(t) {
 const edge=await hookServer(t),providerEdge=await campaignProviderEdge(edge.fetch),sourceEdge=sourceFreshnessEdge(providerEdge.fetch),app=await openApp({upstreamProviders:[providerEdge.provider],outboundService:sourceEdge.fetch});t.after(()=>app.close());await app.claim();
 const {browser,context,page}=await ownerBrowser(t);await page.clock.install({time:new Date()});
 const directory=process.env.AUTH_SCREENSHOTS||'test-results/auth-journeys';await mkdir(directory,{recursive:true});
 page.on('dialog',dialog=>dialog.accept());
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const accessible=async label=>{const results=await new AxeBuilder({page}).analyze();assert.deepEqual(results.violations.filter(v=>['serious','critical'].includes(v.impact)).map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)})),[],label);};
 const confirmEmail=async()=>{
  await page.goto(app.origin+'/app/methods');
  const requested=page.waitForResponse(response=>response.url().endsWith('/auth/identity/email/request'));
  await page.getByRole('button',{name:'Confirm my email',exact:true}).click();assert.equal((await requested).status(),202);
  await page.goto((await app.link()).href);await page.getByRole('button',{name:'Continue to Auth'}).click();
 };
 const shoot=async(name,check,preserve=false)=>{
 const saved=preserve?await page.evaluate((kind)=>({open:[...document.querySelectorAll('details')].map((item,index)=>item.open?index:null).filter(index=>index!==null),forms:[...document.querySelectorAll('form[data-'+kind+'-create]')].filter(form=>form.getClientRects().length>0).map(form=>({selector:form.hasAttribute('data-campaign-create')?'form[data-campaign-create]':form.hasAttribute('data-federation-create')?'form[data-federation-create]':'form[data-source-create]',fields:[...form.querySelectorAll('input:not([type=hidden]),select,textarea')].map((input,index)=>({index,visible:input.getClientRects().length>0,value:input.value,type:input.type,checked:input.checked})).filter(input=>input.visible)}))}),preserve):null;
 for(const [width,theme] of views){
  await page.setViewportSize({width,height:1000});await page.emulateMedia({colorScheme:theme});await page.reload();
  if(saved){for(const index of saved.open)await page.locator('details').nth(index).evaluate(item=>{item.open=true;});for(const form of saved.forms)for(const item of form.fields){const input=page.locator(form.selector).locator('input:not([type=hidden]),select,textarea').nth(item.index);if(item.type==='checkbox')await input.setChecked(item.checked);else if(item.type==='select-one')await input.selectOption(item.value);else await input.fill(item.value);}}

  await expect(page.locator('h1')).toBeVisible();await accessible(`${width} ${theme} ${name}`);if(check)await check(width);
  const fits=await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth);if(!fits){await page.screenshot({path:join(directory,`move-in-${name}-${width}-${theme}-overflow.png`),fullPage:true});console.log('Overflow bounds',await page.evaluate(()=>[...document.querySelectorAll('body *')].map(element=>({tag:element.tagName,classes:String(element.className),right:element.getBoundingClientRect().right})).filter(item=>item.right>innerWidth).slice(-16)));}assert.ok(fits,`${name} fits ${width}px`);
  for(const control of await page.locator('[data-tooltip]:visible').all()){
   await page.mouse.move(0,0);await control.blur();await expect(page.getByRole('tooltip')).toBeHidden();
   await page.clock.pauseAt(await page.evaluate(()=>Date.now()+1000));await control.hover();
   await page.clock.runFor(150);assert.equal(await page.getByRole('tooltip').isVisible(),false,'hover keeps the tooltip hidden during its delay');
   await page.clock.runFor(200);await expect(page.getByRole('tooltip')).toBeVisible();
   await page.mouse.move(0,0);await control.focus();assert.equal(await page.getByRole('tooltip').isVisible(),true);await page.keyboard.press('Escape');await control.blur();await page.clock.resume();
  }
  await page.screenshot({path:join(directory,`move-in-${name}-${width}-${theme}.png`),fullPage:true});
 }await page.setViewportSize({width:1440,height:1000});await page.emulateMedia({colorScheme:'light'});await page.waitForTimeout(250);};

 await enrollOwner(app,page);
 // One person already in Auth, so the review shows that class.
 assert.equal((await context.request.post(app.origin+'/api/auth/people/invite',{data:{email:'existing@northwind.example.com',name:'Esme Existing'},headers:{origin:app.origin}})).status(),201);

 // Owner actions are counted from the People page, as an owner would start.
 const actions=[],screens=new Set();const act=label=>actions.push(label);
 await page.goto(app.origin+'/app/people');screens.add('People');
 await page.getByRole('link',{name:'Move people in'}).click();act('Open Move people in');await expect(page).toHaveURL(app.origin+'/app/move-in');screens.add('Move people in');
 await shoot('empty');
 await page.getByLabel('Export file').setInputFiles(exportFile);act('Choose the export file');
 await page.getByRole('button',{name:'Stage file'}).click();act('Stage file');
 await expect(page).toHaveURL(/\/app\/move-in\?batch=/);screens.add('Review');
 const review=page.getByRole('region',{name:'Staged people table'});
 await expect(review.locator('[data-move-in-row]')).toHaveCount(30);
 for(const reason of ['owner_address','existing_person','duplicate_in_file','disabled_at_source','refused_domain','invalid_email'])await expect(review.locator(`[data-move-in-row][data-reasons~="${reason}"]`).first()).toBeVisible();
 await expect(review.locator('input[name=rows]:checked')).toHaveCount(22);
 await expect(page.locator('[data-batch-proof-notice]')).toHaveCount(1);
 const mailBefore=await outbox(app);
 await shoot('review',async width=>{if(width===390)for(const cell of await page.locator('[data-move-in-row] td').all()){const box=await cell.boundingBox();assert.ok(box&&box.x>=0&&box.x+box.width<=width,'every review field stays in the mobile viewport');}});

 const admittedLoad=page.waitForEvent('load');await page.getByRole('button',{name:'Admit selected'}).click();await admittedLoad;act('Admit selected');
 await expect(review.locator('[data-row-status=admitted]')).toHaveCount(22);
 assert.equal(await outbox(app),mailBefore,'admission sends no mail');
 const invitedResponse=page.waitForResponse(response=>response.url().endsWith('/api/auth/move-in/invite')),invitedLoad=page.waitForEvent('load');
 await page.getByRole('button',{name:'Send invitations'}).click();act('Send invitations');
 const sent=await invitedResponse;assert.equal(sent.status(),200,await sent.text());assert.deepEqual(await sent.json(),{invited:22,failed:[]});await invitedLoad;
 await expect(review.locator('[data-row-status=invited]')).toHaveCount(22);
 assert.equal(await outbox(app),mailBefore+22,'one ordinary invitation per admitted person');
 const people=await(await context.request.get(app.origin+'/api/auth/people')).json();
 assert.equal(people.filter(p=>p.status==='invited'&&p.role==='member').length,23);assert.equal(people.filter(p=>p.role!=='member').length,1);
 const batchUrl=page.url();
 await shoot('admitted');
 await page.goto(app.origin+'/app/people');await shoot('people');

 // One admitted person signs in from their own browser; undo keeps them and says why.
 const member=await browser.newContext();
 assert.equal((await member.request.post(app.origin+'/auth/identity/email/request',{data:{email:'amara.okafor@northwind.example.com'},headers:{origin:app.origin}})).status(),202);
 const memberLink=await app.link();assert.equal((await member.request.post(app.origin+'/auth/identity/email/confirm',{data:{token:memberLink.searchParams.get('token')},headers:{origin:app.origin}})).status(),200);await member.close();
 await confirmEmail();
 await page.goto(batchUrl);await page.getByRole('button',{name:'Undo this batch'}).click();
 await expect(page.locator('[data-undone]')).toBeVisible();
 await expect(page.locator('[data-kept]')).toHaveCount(1);
 assert.equal(await page.locator('[data-kept]').getAttribute('data-kept'),'amara.okafor@northwind.example.com');
 assert.deepEqual((await page.locator('[data-kept]').getAttribute('data-kept-reasons')).split(' '),['signed_in','status_changed','later_activity']);
 await expect(page.locator('[data-row-status=undone]')).toHaveCount(21);
 await shoot('undone');
 await page.goto(app.origin+'/app/activity');await expect(page.locator('[data-activity-detail]').first()).toBeVisible();await shoot('activity');

 await confirmEmail();
 await page.goto(app.origin+'/app/move-in');
 await page.getByLabel('Export file').setInputFiles(fileURLToPath(new URL('../fixtures/move-in/sap-export-users.csv',import.meta.url)));
 await page.getByRole('button',{name:'Stage file'}).click();
 await expect(page).toHaveURL(/\/app\/move-in\?batch=/);
 await expect(review.locator('[data-move-in-row]')).toHaveCount(14);
 await expect(review.getByRole('checkbox',{name:'Admit Céline Nguyễn'})).not.toBeChecked();
 await expect(page.getByRole('cell',{name:'SAP Cloud Identity Services',exact:true})).toBeVisible();
 await expect(page.getByText(/Other fields stay in the CSV, including SAP usernames/)).toBeVisible();

 await migrationJourney({app,edge,browser,owner:context,page,shoot});
 await confirmEmail();await campaignJourney({app,providerEdge,browser,owner:context,page,shoot});
 await confirmEmail();await sourceSetupJourney({app,providerEdge,owner:context,page,shoot,directory,accessible,sourceEdge});

 assert.deepEqual(errors,[],'no browser runtime errors');
 const measured={owner_actions:actions,owner_action_count:actions.length,screens:[...screens],people_admitted:22,invitations_sent:22};
 await writeFile(join(directory,'move-in-measurement.json'),JSON.stringify(measured,null,1)+'\n');
 console.log('Move-in journey:',JSON.stringify(measured));
}

async function reviewOktaBundleBrowser(t) {
 const app=await openApp();t.after(()=>app.close());
 await app.claim();
 const {context,page}=await ownerBrowser(t);
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 await enrollOwner(app,page);
 assert.equal((await context.request.post(app.origin+'/api/auth/people/invite',{data:{email:'existing@northwind.example.com',name:'Esme Existing'},headers:{origin:app.origin}})).status(),201);
 const mailBefore=await outbox(app);
 await page.goto(app.origin+'/app/people');
 await page.getByRole('link',{name:'Move people in'}).click();
 await page.getByLabel('Export file').setInputFiles(oktaBundle);
 const oktaStage=page.waitForResponse(response=>response.url().endsWith('/api/auth/move-in/stage'));
 await page.getByRole('button',{name:'Stage file'}).click();
 assert.equal((await oktaStage).status(),201,'Okta bundle upload succeeds');
 await expect(page.getByRole('link',{name:'Review Okta assignments'})).toHaveAttribute('href','#okta-preview-heading');
 const preview=page.getByRole('region',{name:'Okta group and app preview'});
 await expect(preview.getByText('4 groups, 4 apps and 15 assignment records. 12 assignment records need review.')).toBeVisible();
 const assignments=preview.getByRole('region',{name:'Okta assignment mappings'});
 await expect(assignments.locator('tbody tr')).toHaveCount(15);
 await expect(assignments.getByRole('row').filter({hasText:/00uada/})).toContainText('User ID is missing from the export');
 await expect(assignments.getByText('App ID is missing from the export')).toBeVisible();
 await expect(assignments.getByText('Group ID appears more than once')).toBeVisible();
 await expect(assignments.getByText('Already a person: nothing changes')).toBeVisible();
 await expect(assignments.getByRole('link',{name:'Ada Lovelace'}).first()).toHaveAttribute('href','#move-in-person-0');
 await expect(assignments.getByText('Scope GROUP',{exact:true})).toBeVisible();
 await expect(assignments.getByText('Priority 0',{exact:true})).toBeVisible();
 await expect(preview.getByText('Apps omitted 1 field.')).toBeVisible();
 await expect(preview.getByText('App user assignments omitted 2 fields.')).toBeVisible();
 await expect(preview.getByText('App group assignments omitted 1 field.')).toBeVisible();
 const inventory=preview.getByRole('region',{name:'Okta groups and apps'});
 await expect(inventory.getByText('Unsupported app mode.',{exact:false})).toHaveCount(2);
 await expect(inventory.getByRole('row').filter({hasText:'00gEngineering'})).toContainText('Engineering <review>');
 const directory=process.env.AUTH_SCREENSHOTS||'test-results/auth-journeys';await mkdir(directory,{recursive:true});
 for(const [width,theme] of views) {
  await page.setViewportSize({width,height:1000});await page.emulateMedia({colorScheme:theme});await page.reload();
  await expect(assignments.locator('tbody tr')).toHaveCount(15);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Okta review fits ${width}px`);
  assert.ok(await assignments.evaluate(element=>element.scrollWidth<=element.clientWidth),`Assignment findings fit ${width}px`);
  await assertAccessible(page,`Okta review at ${width}px in ${theme}`);
  await page.screenshot({path:join(directory,`move-in-okta-preview-${width}-${theme}.png`),fullPage:true});
 }
 assert.equal(await outbox(app),mailBefore,'Okta staging sends no mail');
 assert.deepEqual(errors,[],'no browser runtime errors');
}

test('Okta Copperline rehearsal on the emitted Worker reconciles the file and five owner and employee records',async t=>{
 const setupStarted=performance.now(),app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic','--no-sandbox'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const owner=await browser.newContext(),page=await owner.newPage(),cdp=await owner.newCDPSession(page);
 await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 const signIn=async(browserPage,address,returnTo)=>{
  await browserPage.goto(app.origin+'/signin?returnTo='+encodeURIComponent(returnTo));
  await browserPage.getByLabel('Email address',{exact:true}).fill(address);
  const sent=browserPage.waitForResponse(response=>response.url().endsWith('/auth/identity/email/request'));
  await browserPage.getByRole('button',{name:'Email me a sign-in link'}).click();
  assert.equal((await sent).status(),202);
  await browserPage.goto((await app.link()).href);
  await browserPage.getByRole('button',{name:'Continue to Auth'}).click();
  await expect(browserPage).toHaveURL(app.origin+returnTo);
 };
 await signIn(page,app.vars.OWNER_EMAIL,'/setup');
 await page.getByRole('checkbox').check();
 await page.getByRole('button',{name:'Finish setup'}).click();
 await expect(page).toHaveURL(app.origin+'/app');
 await page.goto(app.origin+'/app/methods');
 const registered=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify'));
 await page.getByRole('button',{name:'Register a passkey'}).click();
 assert.equal((await registered).status(),200);
 const ownerReady=performance.now();
 const fileName='okta-copperline-workforce.json',text=await readFile(new URL('../fixtures/move-in/'+fileName,import.meta.url),'utf8');
 const source=JSON.parse(text),organization='https://copperline.example.com',route='/api/auth/move-in/okta';
 const submit=async(digest,expected)=>{
  const response=await owner.request.post(app.origin+route,{headers:{origin:app.origin},data:{fileName,text,organization,exportDate:'2026-12-02',digest}});
  assert.equal(response.status(),expected);
  return response.json();
 };
 const read=async(path,session=owner.request)=>{
  const response=await session.get(app.origin+path);assert.equal(response.status(),200,path);return response.json();
 };
 const outbox=async()=>(await(await app.get('/__dev/outbox',{'x-rer-dev-key':app.vars.RER_DEV_KEY})).text()).match(/href="\/__dev\/outbox\?message=/g)?.length??0;

 const mailBefore=await outbox();
 assert.equal((await read('/api/auth/directory')).total,1);
 const previewStarted=performance.now(),preview=await submit(undefined,200),previewed=performance.now();
 assert.equal(preview.status,'preview');
 assert.equal((await read('/api/auth/directory')).total,1);
 // Copy the closed local database after the dry run and before any imported write.
 const backupStarted=performance.now();
 await app.pause();
 await cp(join(app.directory,'.wrangler/state'),join(app.directory,'pre-okta-state'),{recursive:true});
 await app.resume();
 const applyStarted=performance.now(),receipt=await submit(preview.digest,201),applied=performance.now();
 const replayStarted=performance.now(),replay=await submit(preview.digest,200),replayed=performance.now();
 assert.equal(replay.replayed,true);
 assert.deepEqual(replay.entities,receipt.entities);
 assert.equal(await outbox(),mailBefore,'preview, apply and replay enqueue no mail');
 const seconds=(from,to)=>((to-from)/1000).toFixed(2);
 t.diagnostic(`Owner ready ${seconds(setupStarted,ownerReady)}s. Dry run ${seconds(previewStarted,previewed)}s. Restore point and restart ${seconds(backupStarted,applyStarted)}s. Apply ${seconds(applyStarted,applied)}s. Replay ${seconds(replayStarted,replayed)}s.`);

 const [firstPage,secondPage]=await Promise.all([read('/api/auth/directory?limit=200'),read('/api/auth/directory?limit=200&offset=200')]);
 assert.equal(firstPage.total,1+receipt.entities.users.carried);
 const people=new Map([...firstPage.people,...secondPage.people].map(person=>[person.id,person]));
 const imported=receipt.entities.users.rows.filter(row=>row.authId);
 assert.equal(imported.length,296);
 for(const row of imported){
  const person=people.get(row.authId),record=source[row.path][row.row-1];
  assert.equal(person.sourceIds.directory,'okta:'+organization+':'+record.id);
  assert.equal(person.state,row.state);
  assert.equal(person.role,'member');
  assert.deepEqual(person.apps,[]);
 }
 const {groups}=await read('/api/auth/directory/groups');
 assert.equal(groups.length,receipt.entities.groups.carried);
 assert.equal(groups.reduce((count,group)=>count+group.members.length,0),receipt.entities.memberships.carried);
 for(const row of receipt.entities.groups.rows.filter(row=>row.authId)){
  const group=groups.find(group=>group.id===row.authId);
  assert.equal(group.name,source[row.path][row.row-1].profile.name);
  assert.deepEqual(group.apps,[]);assert.equal(group.rule,null);
 }
 for(const row of receipt.entities.memberships.rows.filter(row=>row.authId))assert.ok(groups.find(group=>group.id===row.authId).members.some(person=>person.id===row.personId));
 for(const [kind,result] of Object.entries(receipt.entities)){
  assert.equal(result.in,result.carried+result.reportedNotCarried,kind);
  assert.ok(result.rows.filter(row=>!row.authId).every(row=>row.reasons?.length),kind);
 }
 const view=await read('/api/auth/move-in?batch='+receipt.batchId);
 assert.deepEqual(view.oktaReceipt.entities,receipt.entities);
 await page.goto(app.origin+'/app/move-in?batch='+receipt.batchId);
 await expect(page.getByRole('heading',{name:'Okta import receipt'})).toBeVisible();
 await expect(page.getByRole('row',{name:'People 301 296 5'})).toBeVisible();
 await page.goto(app.origin+'/app/people');
 await expect(page.locator('[data-person-row]')).toHaveCount(297);
 await expect(page.locator('.group-row').getByText('Field Service – Équipe Nord',{exact:true})).toBeVisible();
 const profileLabels={name:'Name',department:'Department',location:'Location',title:'Job title'};
 for(const row of imported.slice(0,5)){
  const record=source[row.path][row.row-1],person=people.get(row.authId),profile=record.profile;
  const expected={name:profile.displayName??profile.firstName+' '+profile.lastName,department:profile.department,location:profile.city,title:row.row===5?null:profile.title};
  const ownerRow=page.locator('[data-person-row]').filter({hasText:profile.email});
  await expect(ownerRow.locator('.person-name')).toHaveText(expected.name);
  await expect(ownerRow.locator('.email-text')).toHaveText(profile.email);
  await expect(ownerRow.getByText('Active',{exact:true})).toBeVisible();
  await ownerRow.locator('[data-edit-person]').click();
  for(const [field,value] of Object.entries(expected))await expect(page.locator('#edit-'+field)).toHaveValue(value??'');
  await expect(page.locator('#edit-email')).toHaveValue(profile.email);
  await page.getByRole('dialog',{name:'Edit person'}).getByRole('button',{name:'Cancel'}).click();

  // Only the employee's later ordinary sign-in requests a link in this local outbox.
  const employee=await browser.newContext();
  try{
   const employeePage=await employee.newPage();
   await signIn(employeePage,profile.email,'/app');
   await employeePage.goto(app.origin+'/app/account');
   const own=await read('/api/auth/profile',employee.request);
   assert.deepEqual(own.person,{id:person.id,email:profile.email,name:expected.name});
   for(const [field,value] of Object.entries(expected)){
    const result=own.fields.find(x=>x.key===field);
    assert.equal(result.value,value);
    if(value){
     assert.equal(result.protectedBy,'directory');
     const control=employeePage.locator('[data-profile-autosave] .field').filter({has:employeePage.getByText(profileLabels[field],{exact:true})});
     await expect(control.locator('.field-value')).toHaveText(value);
    }
   }
   const forbidden=await employee.request.get(app.origin+'/api/auth/move-in?batch='+receipt.batchId);
   assert.equal(forbidden.status(),403);
  }finally{await employee.close();}
 }
 t.diagnostic(`Five owner and employee spot checks completed in ${seconds(replayed,performance.now())}s.`);
});
