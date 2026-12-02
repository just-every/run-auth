import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {cp,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {chromium,expect} from '@playwright/test';
import {openApp} from './runtime.mjs';

async function passwordSite(t,credential) {
 const site={posts:0,action:'/session',changedAction:null,baseTarget:null};
 const server=createServer(async(req,res)=>{
  if(req.url==='/signin'&&req.method==='GET') {
   res.setHeader('content-type','text/html');
   return res.end(`<!doctype html><title>Stockroom</title>${site.baseTarget?`<base target="${site.baseTarget}">`:''}<h1>Stockroom sign-in</h1>
    <form action="${site.action}" method="post">
    <label>Username <input id="login" name="user" autocomplete="username"></label>
    <label>Password <input id="pass" name="password" type="password" autocomplete="current-password"></label>
    <button>Sign in</button></form>${site.changedAction?`<script>document.querySelector('form').addEventListener('input',event=>{event.currentTarget.action=${JSON.stringify(site.changedAction)}})</script>`:''}`);
  }
  if(req.url==='/session'&&req.method==='POST') {
   site.posts++;
   let body='';for await(const part of req)body+=part;
   const fields=new URLSearchParams(body);
   const accepted=fields.get('user')===credential.username&&fields.get('password')===credential.password;
   res.writeHead(accepted?200:403,{'content-type':'text/html'});
   return res.end(`<!doctype html><title>Stockroom</title><h1>${accepted?'Signed in to Stockroom':'Sign-in refused'}</h1>`);
  }
  res.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>{
  server.close(resolve);
  server.closeAllConnections();
 }));
 site.signIn=`http://localhost:${server.address().port}/signin`;
 site.session=`http://localhost:${server.address().port}/session`;
 return site;
}

async function extensionBrowser(t) {
 const directory=await mkdtemp(join(tmpdir(),'auth-chrome-'));
 let context;
 t.after(async()=>{try {await context?.close();} finally {await rm(directory,{recursive:true,force:true});}});
 const extension=join(directory,'extension');
 await cp(new URL('../../extensions/chrome/',import.meta.url),extension,{recursive:true});
 const path=join(extension,'manifest.json');
 // Chromium's toolbar is outside Playwright. Grant the two toolbar permissions
 // on the loopback host in this test profile and invoke the same popup message.
 const manifest=JSON.parse(await readFile(path,'utf8'));
 manifest.host_permissions=['http://localhost/*'];
 await writeFile(path,JSON.stringify(manifest));
 context=await chromium.launchPersistentContext(join(directory,'profile'),{
  channel:'chromium',headless:true,executablePath:process.env.AUTH_CHROMIUM||undefined,
  ignoreDefaultArgs:['--disable-extensions'],
  args:['--no-sandbox','--use-mock-keychain','--password-store=basic',
   `--disable-extensions-except=${extension}`,`--load-extension=${extension}`],
 });
 const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker',{timeout:15000});
 const popup=await context.newPage();
 await popup.goto(new URL('popup.html',worker.url()).href);
 return {context,popup};
}

test('Chrome fills an assigned employee’s saved sign-in on the configured page and refuses a lookalike and an unassignment',async t=>{
 const credential={username:'stock-'+randomBytes(6).toString('hex'),password:randomBytes(24).toString('base64url')};
 const site=await passwordSite(t,credential),lookalike=await passwordSite(t,credential);
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const {context:employee,popup}=await extensionBrowser(t);
 const browser=await chromium.launch({headless:true,executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const admin=await browser.newPage();
 admin.on('dialog',dialog=>dialog.accept());
 const cdp=await admin.context().newCDPSession(admin);
 await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await admin.goto(app.origin+'/signin?returnTo=%2Fsetup');
 await admin.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);
 await admin.getByRole('button',{name:'Email me a sign-in link'}).click();
 await admin.goto((await app.link()).href);
 await admin.getByRole('button',{name:'Continue to Auth'}).click();
 await expect(admin).toHaveURL(app.origin+'/setup');
 await admin.getByRole('checkbox').check();
 await admin.getByRole('button',{name:'Finish setup'}).click();
 await expect(admin).toHaveURL(app.origin+'/app');
 await admin.goto(app.origin+'/app/methods');
 const registered=admin.waitForResponse(r=>r.url().endsWith('/passkeys/register/verify'));
 await admin.getByRole('button',{name:'Register a passkey'}).click();
 assert.equal((await registered).status(),200);

 const email='stock-employee@example.com';
 assert.equal((await admin.request.post(app.origin+'/api/auth/people/invite',{data:{email,name:'Stock Employee'},headers:{origin:app.origin}})).status(),201);
 const account=await employee.newPage();
 assert.equal((await employee.request.post(app.origin+'/auth/identity/email/request',{data:{email},headers:{origin:app.origin}})).status(),202);
 const link=await app.link();
 assert.equal((await employee.request.post(app.origin+'/auth/identity/email/confirm',{data:{token:link.searchParams.get('token')},headers:{origin:app.origin}})).status(),200);
 await admin.goto(app.origin+'/app/apps');
 const insecure=await admin.request.post(app.origin+'/api/auth/company-apps/swa/create',{
  headers:{origin:app.origin},data:{name:'Outside loopback',launchUrl:'http://127.example.test/signin',usernameSelector:'#login',passwordSelector:'#pass'},
 });
 assert.equal(insecure.status(),400);
 const add=admin.getByRole('region',{name:'Add a password-only app'});
 await add.getByLabel('App name').fill('Stockroom');
 await add.getByLabel('Exact sign-in URL').fill(site.signIn);
 await add.getByLabel('Username field selector').fill('#login');
 await add.getByLabel('Password field selector').fill('#pass');
 await add.getByRole('button',{name:'Add password-only app'}).click();
 const appPanel=admin.getByRole('region',{name:'Stockroom',exact:true});
 await expect(appPanel.getByText('Password sign-in · Individual credentials')).toBeVisible();
 await appPanel.getByLabel('Give access to').selectOption({label:email});
 await appPanel.getByRole('button',{name:'Assign',exact:true}).click();
 await expect(appPanel.getByRole('button',{name:'Remove access'})).toBeVisible();

 await account.goto(app.origin+'/app/account');
 const tile=account.locator('[data-launcher-tile]').filter({hasText:'Stockroom'});
 await tile.getByText('Save app sign-in',{exact:true}).click();
 await tile.getByLabel('App username').fill(credential.username);
 await tile.getByLabel('App password').fill(credential.password);
 await tile.getByRole('button',{name:'Save sign-in'}).click();
 await expect(tile.getByText('Password sign-in saved')).toBeVisible();
 assert.ok(!(await account.content()).includes(credential.password));
 await popup.getByLabel('Your Auth site').fill(account.url());
 await popup.getByRole('button',{name:'Connect Auth site'}).click();
 await expect(popup.getByRole('status')).toContainText('Connected.');

 const opened=employee.waitForEvent('page');
 await tile.getByRole('link',{name:'Open',exact:true}).click();
 const target=await opened;
 await expect(target).toHaveURL(site.signIn);
 const fill=page=>popup.evaluate(async url=>{
  const tab=(await chrome.tabs.query({url:'http://localhost/*'})).find(tab=>tab.url===url);
  const {message}=await chrome.runtime.sendMessage({action:'fill',tabId:tab.id});
  return message;
 },page.url());
 assert.equal(await fill(target),'Sign-in submitted.');
 await expect(target.getByRole('heading',{name:'Signed in to Stockroom'})).toBeVisible();
 assert.equal(site.posts,1);

 await target.goto(lookalike.signIn);
 const denied='This sign-in page has no app you can access through Auth.';
 assert.equal(await fill(target),denied);
 await expect(target.getByLabel('Username')).toHaveValue('');
 await expect(target.getByLabel('Password')).toHaveValue('');
 assert.equal(lookalike.posts,0);

 site.action=lookalike.session;
 await target.goto(site.signIn);
 assert.equal(await fill(target),'Could not fill the configured sign-in form.');
 await expect(target.getByLabel('Password')).toHaveValue('');
 assert.equal(lookalike.posts,0);
 site.action='/session';

 site.changedAction=lookalike.session;
 await target.goto(site.signIn);
 assert.equal(await fill(target),'Could not fill the configured sign-in form.');
 await expect(target.getByLabel('Username')).toHaveValue('');
 await expect(target.getByLabel('Password')).toHaveValue('');
 assert.equal(lookalike.posts,0);
 site.changedAction=null;

 site.baseTarget='_blank';
 await target.goto(site.signIn);
 assert.equal(await fill(target),'Could not fill the configured sign-in form.');
 await expect(target.getByLabel('Password')).toHaveValue('');
 assert.equal(site.posts,1);
 site.baseTarget=null;

 // Direct visits use the same live release path as the launcher.
 await target.goto(site.signIn);
 assert.equal(await fill(target),'Sign-in submitted.');
 await expect(target.getByRole('heading',{name:'Signed in to Stockroom'})).toBeVisible();

 await appPanel.getByRole('button',{name:'Remove access'}).click();
 await expect(appPanel.getByText('Nobody is assigned yet.')).toBeVisible();
 await target.goto(site.signIn);
 assert.equal(await fill(target),denied);
 await expect(target.getByLabel('Password')).toHaveValue('');
 assert.equal(site.posts,2);
 await account.reload();
 await expect(tile).toHaveCount(0);
});
