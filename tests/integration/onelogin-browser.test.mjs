import assert from 'node:assert/strict';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {chromium,expect} from '@playwright/test';
import {openApp} from './runtime.mjs';

const csv=fileURLToPath(new URL('../fixtures/move-in/onelogin-user-details.csv',import.meta.url));

test('OneLogin User Details CSV can be staged and admitted from People',async t=>{
 const app=await openApp();t.after(()=>app.close());
 await app.claim();
 const browser=await chromium.launch({headless:true,args:['--use-mock-keychain','--password-store=basic','--no-sandbox'],executablePath:process.env.AUTH_CHROMIUM||undefined});
 t.after(()=>browser.close());
 const context=await browser.newContext(),page=await context.newPage();
 const cdp=await context.newCDPSession(page);
 await cdp.send('WebAuthn.enable');
 await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});

 await page.goto(app.origin+'/signin?returnTo=%2Fsetup');
 await page.getByLabel('Email address',{exact:true}).fill(app.vars.OWNER_EMAIL);
 await page.getByRole('button',{name:'Email me a sign-in link'}).click();
 await page.goto((await app.link()).href);
 await page.getByRole('button',{name:'Continue to Auth'}).click();
 await expect(page).toHaveURL(app.origin+'/setup');
 await page.getByRole('checkbox').check();
 await page.getByRole('button',{name:'Finish setup'}).click();
 await expect(page).toHaveURL(app.origin+'/app');
 await page.goto(app.origin+'/app/methods');
 const registered=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/verify'));
 await page.getByRole('button',{name:'Register a passkey'}).click();
 assert.equal((await registered).status(),200);
 await expect(page.getByRole('button',{name:'Confirm with a passkey'})).toBeVisible();
 const confirmation=page.waitForResponse(response=>response.url().endsWith('/auth/identity/email/request'));
 await page.getByRole('button',{name:'Confirm my email'}).click();
 assert.equal((await confirmation).status(),202);
 await page.goto((await app.link()).href);
 await page.getByRole('button',{name:'Continue to Auth'}).click();
 await expect(page).toHaveURL(app.origin+'/app/methods');

 await page.goto(app.origin+'/app/people');
 await page.getByRole('link',{name:'Move people in'}).click();
 await expect(page.getByText(/OneLogin \(User Details CSV\)/)).toBeVisible();
 await page.getByLabel('Export file').setInputFiles(csv);
 await page.getByLabel('Exported on').fill('2026-10-11');
 await page.getByRole('button',{name:'Stage file'}).click();
 await expect(page).toHaveURL(/\/app\/move-in\?batch=/);
 await expect(page.getByText(/OneLogin export dated 2026-10-11/)).toBeVisible();
 await expect(page.getByText(/Auth discards the original status and state text/)).toBeVisible();
 const review=page.getByRole('region',{name:'Staged people table'});
 await expect(review.locator('[data-move-in-row]')).toHaveCount(16);
 const active=review.getByRole('row').filter({hasText:'ines@riverstone.example.com'});
 await expect(active).toContainText('1047601');
 await expect(active).toContainText('Department Research, Development & Quality');
 await expect(active.getByRole('checkbox')).toBeChecked();
 for(const [email,finding] of [['celine@riverstone.example.com','Disabled at source'],['alex@riverstone.example.com','Active status unconfirmed']]){
  const row=review.getByRole('row').filter({hasText:email});
  await expect(row).toContainText(finding);
  await expect(row.getByRole('checkbox')).not.toBeChecked();
 }

 for(const other of await review.locator('input[name=rows]:not([value="0"])').all()){
  if(await other.isChecked())await other.uncheck();
 }
 await page.getByRole('button',{name:'Admit selected'}).click();
 await expect(active).toContainText('Admitted, not yet sent');
 await expect(review.locator('[data-row-status=admitted]')).toHaveCount(1);
});
