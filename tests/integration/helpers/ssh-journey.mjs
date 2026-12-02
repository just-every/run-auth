import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {expect} from '@playwright/test';

export async function sshJourney({app,page}) {
 const client=page.context().request;
 const post=async(path,data,status=200)=>{
  const response=await client.post(app.origin+'/api/auth/'+path,{data,headers:{origin:app.origin}});
  assert.equal(response.status(),status,path);
  return response.json();
 };
 const {id:groupId}=await post('groups/create',{name:'SSH browser engineers'},201);
 await post('groups/add',{groupId,email:app.vars.OWNER_EMAIL});
 await page.getByRole('link',{name:'SSH access',exact:true}).click();
 await expect(page).toHaveURL(app.origin+'/app/ssh');
 await page.getByLabel('Server group name').fill('SSH browser Linux');
 await page.getByLabel('Auth group',{exact:true}).selectOption(groupId);
 await page.getByRole('button',{name:'Add server group'}).click();
 await expect(page.getByRole('heading',{name:'SSH browser Linux'})).toBeVisible();
 await expect(page.getByLabel('SSH certificate authority public key')).toBeVisible();

 const key=join(app.directory,'browser-ssh-key');
 execFileSync('ssh-keygen',['-q','-t','ed25519','-N','','-f',key]);
 await page.getByLabel('Ed25519 public key').fill(await readFile(key+'.pub','utf8'));
 await page.getByRole('button',{name:'Prepare key verification'}).click();
 const command=page.getByLabel('Verification command');
 await expect(command).toBeFocused();
 const displayed=await command.inputValue();
 const message=/^printf '%s' '(Auth SSH certificate request [A-Za-z0-9_-]{43})' \| ssh-keygen -Y sign -f ~\/\.ssh\/id_ed25519 -n auth-ssh$/.exec(displayed)?.[1];
 assert.ok(message,'the page provides a command for the current challenge');
 const signature=execFileSync('ssh-keygen',['-Y','sign','-f',key,'-n','auth-ssh'],{input:message,encoding:'utf8',stdio:['pipe','pipe','pipe']});
 await page.getByLabel('SSH signature').fill(signature);
 await page.getByRole('button',{name:'Issue SSH certificate'}).click();
 const downloadLink=page.getByRole('link',{name:'Download certificate'});
 await expect(downloadLink).toBeFocused();
 const downloaded=page.waitForEvent('download');
 await downloadLink.click();
 const download=await downloaded;
 assert.equal(download.suggestedFilename(),'id_ed25519-cert.pub');
 const certificate=join(app.directory,download.suggestedFilename());
 await download.saveAs(certificate);
 assert.ok(/Type:\s+ssh-ed25519-cert-v01@openssh\.com user certificate/.test(execFileSync('ssh-keygen',['-Lf',certificate],{encoding:'utf8'})));
 await page.setViewportSize({width:390,height:1000});
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'SSH setup and issuance fit a mobile viewport');
 await page.setViewportSize({width:1440,height:1000});
 await page.goto(app.origin+'/app/activity?event=ssh.certificate_issued');
 const event=page.getByRole('row').filter({hasText:'SSH Certificate Issued'});
 await expect(event).toContainText('SSH browser Linux');
 await expect(event).toContainText(app.vars.OWNER_EMAIL);
 await post('groups/delete',{id:groupId});
}
