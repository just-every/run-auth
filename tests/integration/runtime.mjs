import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createServer} from 'node:net';
import {randomBytes} from 'node:crypto';
import {mkdtemp, rm, writeFile, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {productionPlan,projectMiniflare} from '@runeditrun/rer/internal/onboarding/production-options.mjs';

// The emitted Worker under the same Miniflare plan rer preview serves, in this process.
async function productionRuntime(directory,origin,port,host,outboundService) {
 const {Miniflare,convertV4MiniflareOptions}=await projectMiniflare(directory);
 const plan=await productionPlan(directory,origin,port,host);
 if(outboundService){if(plan.workers)for(const worker of plan.workers)worker.outboundService=outboundService;else plan.outboundService=outboundService;}
 const runtime=new Miniflare({...convertV4MiniflareOptions(plan),resourcePersistencePath:join(directory,'.wrangler/state/v3')});
 return {ready:runtime.ready,dispose:()=>runtime.dispose()};
}

const root=fileURLToPath(new URL('../../',import.meta.url));
export async function openApp({upstreamProviders,outboundService,agentModelKey,mail,mailOff}={}) {
 const socket=createServer();await new Promise(resolve=>socket.listen(0,'127.0.0.1',resolve));
 const port=socket.address().port;await new Promise(resolve=>socket.close(resolve));
 const origin=`http://localhost:${port}`,directory=await mkdtemp(join(tmpdir(),'auth-integration-'));
 const secret=()=>randomBytes(32).toString('base64url');
 const vars={AUTH_LOCAL:'true',AUTH_ORIGIN:origin,OWNER_EMAIL:'owner@example.com',AUTH_ENCRYPTION_KEY:secret(),SESSION_SECRET:secret(),SETUP_TOKEN:secret(),MAIL_PROVIDER:'development',MAIL_FROM:'auth@localhost.test',RER_DEV_KEY:secret()};
 if(mail)Object.assign(vars,{MAIL_PROVIDER:mail.provider,MAIL_API_KEY:mail.key,MAIL_FROM:'auth@example.com',MAIL_SENDGRID_WEBHOOK_KEY:mail.verificationKey});
 if(mailOff){vars.MAIL_PROVIDER='none';delete vars.MAIL_FROM;}
 if(agentModelKey)vars.AUTH_AGENT_MODEL_KEY=agentModelKey;
 if(upstreamProviders)vars.AUTH_UPSTREAM_PROVIDERS=JSON.stringify(upstreamProviders);
 await writeFile(join(directory,'.dev.vars'),Object.entries(vars).map(([k,v])=>`${k}=${v}`).join('\n')+'\n',{mode:0o600});
 await symlink(join(root,'node_modules'),join(directory,'node_modules'),'dir');
 await symlink(join(root,'dist'),join(directory,'dist'),'dir');
 let runtime;
 const cleanup=async()=>{
  try {await runtime?.dispose();} finally {
   try {await rm(directory,{recursive:true,force:true});} finally {
    // Wrangler keeps scratch (.wrangler/tmp) beside the emitted config; the artifact producer refuses that folder, so leave the build output as rer build wrote it.
    await rm(join(root,'dist/server/.wrangler'),{recursive:true,force:true});
   }
  }
 };
 try {
  execFileSync(process.execPath,[join(root,'node_modules/wrangler/bin/wrangler.js'),'d1','migrations','apply','DB','--local','--persist-to',join(directory,'.wrangler/state'),'--config',join(root,'dist/server/wrangler.json')],{stdio:'ignore',env:{...process.env,CI:'true',WRANGLER_SEND_METRICS:'false',X_LOCAL_EXPLORER:'false'}});
  // Use the same emitted-Worker runtime as rer setup/preview. Wrangler dev's
  // own trigger endpoint is deliberately not a public application listener.
  runtime=await productionRuntime(directory,origin,port,'127.0.0.1',outboundService);await runtime.ready;
 }catch(error){await cleanup();throw error;}
 const outboxHeaders={'x-rer-dev-key':vars.RER_DEV_KEY};
 async function messagePaths(prefix='') {
  const listing=await app.get(prefix+'/__dev/outbox',outboxHeaders);
  assert.equal(listing.status,200);
  return Array.from((await listing.text()).matchAll(/href="((?:\/org\/[a-f0-9]{32})?\/__dev\/outbox\?message=[^"]+)"/g),match=>match[1].replaceAll('&amp;','&'));
 }
 async function messageLink(path,prefix='',purpose='email') {
  const response=await app.get((path.startsWith('/org/')?'':prefix)+path,outboxHeaders);
  assert.equal(response.status,200);
  const detail=await response.text();
  const value=detail.match(purpose==='onboarding'?/href="([^"]*\/auth\/identity\/onboarding\?[^"]+)"/:/href="([^"]*\/auth\/identity\/email\/confirm\?token=[^"]+)"/)?.[1];
  return value&&new URL(value.replaceAll('&amp;','&'),origin);
 }
 const app={origin,vars,directory,async pause(){await runtime?.dispose();runtime=null;},async resume(){runtime=await productionRuntime(directory,origin,port,'127.0.0.1',outboundService);await runtime.ready;},close:cleanup,
  get:(path,headers={})=>fetch(origin+path,{headers,redirect:'manual'}),
  post:(path,data={},cookie)=>fetch(origin+path,{method:'POST',redirect:'manual',headers:{origin,'content-type':'application/json',...(cookie?{cookie}:{})},body:JSON.stringify(data)}),
  async claim(){const response=await app.post('/auth/bootstrap',{token:vars.SETUP_TOKEN,displayName:'Owner'});assert.equal(response.status,303);return cookieOf(response);},
  async link(prefix='',purpose='email'){
   const [path]=await messagePaths(prefix);
   assert.ok(path,'real outbox has a message');
   const link=await messageLink(path,prefix,purpose);
   assert.ok(link,'outbox has Auth confirmation link');
   return link;
  },
  async requestSignIn(returnTo='/app/account',address=vars.OWNER_EMAIL){
   const earlier=new Set(await messagePaths());
   const response=await app.post('/auth/identity/email/request',{email:address,returnTo});
   assert.equal(response.status,202);
   // The response returns before delivery. A previous request may have left
   // an email link in this outbox, especially after the runtime restarts.
   const deadline=Date.now()+5000;
   let link;
   while(!link&&Date.now()<deadline){
    for(const path of await messagePaths()){
     if(earlier.has(path))continue;
     earlier.add(path);
     link=await messageLink(path);
     if(link)break;
    }
    if(!link)await delay(50);
   }
   assert.ok(link,'real outbox delivered a new Auth confirmation link');
   return {link,response};
  },
  async signIn(returnTo='/app/account',address=vars.OWNER_EMAIL){
   const {link,response}=await app.requestSignIn(returnTo,address);
   const confirmed=await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')},cookieOf(response));
   assert.equal(confirmed.status,200);
   return cookieOf(confirmed);
  }
 };
 return app;
}
export const cookieOf=response=>response.headers.getSetCookie().map(line=>line.split(';')[0]).join('; ');
