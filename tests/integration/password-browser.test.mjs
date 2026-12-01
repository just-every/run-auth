import assert from 'node:assert/strict';
import {test} from 'node:test';
import {chromium,expect} from '@playwright/test';
import {openApp} from './runtime.mjs';

test('workforce password recovery uses a registered passkey, unlocks and replaces a locked password, and ends old password sessions',async t=>{
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const browser=await chromium.launch({headless:true,executablePath:process.env.AUTH_CHROMIUM||undefined,args:['--no-sandbox','--use-mock-keychain','--password-store=basic']});
 t.after(()=>browser.close());
 const employeeEmail='password-employee@example.com';
 const oldPassword='Enrolled grove 38!';
 const newPassword='Changed path 59!';
 const base='/auth/identity/password';
 const post=(context,path,data)=>context.request.post(app.origin+path,{headers:{origin:app.origin},data});
 const client=async()=>{
  const context=await browser.newContext({viewport:{width:390,height:1000}}),page=await context.newPage();
  const cdp=await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  return {context,page};
 };
 const openEmail=async(page,prefix='')=>{
  await page.goto((await app.link(prefix)).href);
  await page.getByRole('button',{name:'Continue to Auth'}).click();
 };
 const confirmEmail=async({context,page},address,returnTo,prefix='')=>{
  assert.equal((await post(context,prefix+'/auth/identity/email/request',{email:address,returnTo})).status(),202);
  await openEmail(page,prefix);
 };
 const enroll=async(page,prefix='')=>{
  await page.goto(app.origin+prefix+'/app/methods');
  const response=page.waitForResponse(r=>r.url().endsWith('/passkeys/register/verify')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Register a passkey'}).click();
  assert.equal((await response).status(),200);
  await expect(page.getByText('1 registered',{exact:true})).toBeVisible();
 };
 const reset=async(page,password)=>{
  await page.getByLabel('New password').fill(password);
  const response=page.waitForResponse(r=>r.url().endsWith(base+'/verify')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Set or reset with passkey'}).click();
  return response;
 };
 const signIn=async(page,password)=>{
  await page.goto(app.origin+'/signin?stepup=1&returnTo=%2Fapp');
  await page.getByText('Use a workforce password',{exact:true}).click();
  await page.getByLabel('Work email').fill(employeeEmail);
  await page.getByLabel('Password',{exact:true}).fill(password);
  const response=page.waitForResponse(r=>r.url().endsWith(base+'/sign-in')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Sign in with password'}).click();
  return response;
 };

 const owner=await client(),employee=await client(),anonymous=await browser.newContext();
 await owner.page.goto(app.origin+'/signin');
 await expect(owner.page.getByText('Use a workforce password',{exact:true})).toHaveCount(0);
 await confirmEmail(owner,app.vars.OWNER_EMAIL,'/setup');
 await owner.page.getByRole('checkbox').check();
 await owner.page.getByRole('button',{name:'Finish setup'}).click();
 await enroll(owner.page);
 const foreign=await post(owner.context,'/api/auth/organizations/create',{name:'Independent employer'});
 assert.equal(foreign.status(),201);
 const otherPrefix='/org/'+(await foreign.json()).id;
 await owner.page.getByText('Workforce passwords',{exact:true}).click();
 const enabled=owner.page.waitForResponse(r=>r.url().endsWith('/factors/password/configure'));
 await owner.page.getByRole('button',{name:'Enable workforce passwords'}).click();
 assert.equal((await enabled).status(),200);
 assert.equal((await post(owner.context,base+'/options',{operation:'reset'})).status(),403,'a privileged account uses the separate recovery flow');
 assert.equal((await post(owner.context,'/api/auth/people/invite',{email:employeeEmail,name:'Workforce Employee'})).status(),201);

 await confirmEmail(employee,employeeEmail,'/app/methods');
 await enroll(employee.page);
 await employee.context.clearCookies();
 await employee.page.goto(app.origin+'/signin?returnTo=%2Fapp');
 await employee.page.getByText('Use a workforce password',{exact:true}).click();
 await employee.page.getByRole('link',{name:'Reset or unlock your password'}).click();
 await expect(employee.page.getByRole('heading',{name:'Reset or unlock your password'})).toBeVisible();
 const recoveryPath=new URL(employee.page.url()).pathname+new URL(employee.page.url()).search;
 const requestRecovery=async address=>{
  await employee.page.getByLabel('Email address').fill(address);
  const response=employee.page.waitForResponse(r=>r.url().endsWith(base+'/email')&&r.request().method()==='POST');
  await employee.page.getByRole('button',{name:'Email me a confirmation link'}).click();
  const result=await response;assert.equal(result.status(),202);return result.json();
 };
 const unknown=await requestRecovery('unknown-password-user@example.com');
 assert.deepEqual(await requestRecovery(employeeEmail),unknown,'the email recovery entry does not reveal membership');
 await openEmail(employee.page);
 await expect(employee.page.getByLabel('New password')).toBeVisible();
 assert.ok(await employee.page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 assert.equal((await reset(employee.page,oldPassword)).status(),200);
 await expect(employee.page.getByRole('status')).toContainText('Password reset');

 const passwordClient=await browser.newContext(),passwordPage=await passwordClient.newPage();
 assert.equal((await signIn(passwordPage,oldPassword)).status(),200);
 await expect(passwordPage).toHaveURL(app.origin+'/app');
 assert.equal((await passwordClient.request.get(app.origin+'/api/auth/me')).status(),200);
 assert.equal((await passwordClient.request.get(app.origin+'/api/auth/people')).status(),403,'password sessions cannot administer');
 const lock=async()=>{
  for(let attempt=0;attempt<10;attempt++)assert.equal((await post(anonymous,base+'/sign-in',{email:employeeEmail,password:'Incorrect test password'})).status(),403);
  const locked=await post(anonymous,base+'/sign-in',{email:employeeEmail,password:oldPassword});
  const unknown=await post(anonymous,base+'/sign-in',{email:'unlisted@example.com',password:oldPassword});
  assert.equal(locked.status(),403);assert.equal(unknown.status(),403);assert.deepEqual(await locked.json(),await unknown.json());
 };
 await lock();
 const unlock=employee.page.waitForResponse(r=>r.url().endsWith(base+'/verify')&&r.request().method()==='POST');
 await employee.page.getByRole('button',{name:'Unlock with passkey'}).click();
 assert.equal((await unlock).status(),200);
 await expect(employee.page.getByRole('status')).toContainText('Password unlocked');
 assert.equal((await post(anonymous,base+'/sign-in',{email:employeeEmail,password:oldPassword})).status(),200,'unlock keeps the current password');
 assert.equal((await passwordClient.request.get(app.origin+'/api/auth/me')).status(),200,'unlock keeps existing sessions');
 await lock();

 // This browser holds the owner's authenticator and an employee email session.
 // Neither the email session by itself nor the unrelated passkey can reset it.
 await owner.context.clearCookies();
 await confirmEmail(owner,employeeEmail,recoveryPath);
 const options=await post(owner.context,base+'/options',{operation:'reset'});
 assert.equal(options.status(),200);
 const {transaction}=await options.json();
 assert.equal((await post(owner.context,base+'/verify',{operation:'reset',transaction,password:newPassword})).status(),400);
 assert.equal((await reset(owner.page,newPassword)).status(),400);
 await expect(owner.page.getByRole('alert')).toContainText('Use a passkey registered to this account');
 assert.equal((await post(anonymous,base+'/sign-in',{email:employeeEmail,password:oldPassword})).status(),403,'refused recovery leaves the password locked');

 const changed=await reset(employee.page,newPassword);
 assert.equal(changed.status(),200);
 await expect(employee.page.getByRole('status')).toContainText('Password reset');
 assert.equal((await post(employee.context,base+'/verify',changed.request().postDataJSON())).status(),400,'a completed assertion cannot be replayed');
 assert.equal((await passwordClient.request.get(app.origin+'/api/auth/me')).status(),401,'the previous password session has ended');
 assert.equal((await employee.context.request.get(app.origin+'/api/auth/me')).status(),200,'the separate email session is still valid');
 assert.equal((await signIn(passwordPage,oldPassword)).status(),403);
 assert.equal((await signIn(passwordPage,newPassword)).status(),200);
 await expect(passwordPage).toHaveURL(app.origin+'/app');
 await expect(passwordPage.getByText('Development identity, Password',{exact:true})).toBeVisible();
 assert.equal((await post(passwordClient,otherPrefix+base+'/sign-in',{email:employeeEmail,password:newPassword})).status(),403);
 assert.equal((await passwordClient.request.get(app.origin+otherPrefix+'/api/auth/me')).status(),401);

 const otherOwner=await client(),otherEmployee=await client();
 const otherPassword='Independent harbor 72!';
 await confirmEmail(otherOwner,app.vars.OWNER_EMAIL,'/app/methods',otherPrefix);
 await enroll(otherOwner.page,otherPrefix);
 assert.equal((await post(otherOwner.context,otherPrefix+'/api/auth/factors/password/configure',{enabled:'on'})).status(),200);
 assert.equal((await post(otherOwner.context,otherPrefix+'/api/auth/organizations/invite',{email:employeeEmail,name:'Independent Employee'})).status(),201);
 await confirmEmail(otherEmployee,employeeEmail,'/app/methods',otherPrefix);
 await enroll(otherEmployee.page,otherPrefix);
 await otherEmployee.page.goto(app.origin+otherPrefix+recoveryPath);
 assert.equal((await reset(otherEmployee.page,otherPassword)).status(),200);
 const otherSignIn=password=>post(anonymous,otherPrefix+base+'/sign-in',{email:employeeEmail,password});
 assert.equal((await otherSignIn(newPassword)).status(),403,'the same email in another enabled employer has its own credential');
 assert.equal((await otherSignIn(otherPassword)).status(),200);
 assert.equal((await post(anonymous,base+'/sign-in',{email:employeeEmail,password:otherPassword})).status(),403);
 assert.equal((await passwordClient.request.get(app.origin+'/api/auth/me')).status(),200,'reset in the isolated employer keeps the root password session');
});
