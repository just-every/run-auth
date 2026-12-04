import {test} from 'node:test';
import assert from 'node:assert/strict';
import {openApp,cookieOf} from './runtime.mjs';
import {register} from '../auth/webauthn.mjs';
import branding from '../../src/branding.json' with {type:'json'};
import {escapeHtml} from '../../src/modules/operator-auth/http.mjs';

test('emitted Auth protects private documents and Base authority seams; email proof belongs to the requesting browser',async t=>{
 const app=await openApp();t.after(()=>app.close());
 const baseCookie=await app.claim();
 assert.equal((await app.get('/auth/session',{cookie:baseCookie})).status,200);
 assert.equal((await app.get('/api/auth/me',{cookie:baseCookie})).status,401,'Base owner bootstrap grants no Auth session');
 assert.equal((await app.post('/auth/identity/passkeys/register/options',{},baseCookie)).status,401);
 for(const path of ['/cdn-cgi/local/explorer/api/config','/cdn-cgi/handler/scheduled','/.rer/local/dev-key.env','/.seed/installer/state.json'])assert.equal((await app.get(path)).status,404,path);
 const anonymous=await app.get('/app/people');assert.equal(anonymous.status,303);assert.match(anonymous.headers.get('location'),/^\/signin/);
 const setup=await app.post('/setup');assert.equal(setup.status,401);
 const requested=await app.post('/auth/identity/email/request',{email:app.vars.OWNER_EMAIL,returnTo:'/app/methods?from=oidc'});
 assert.equal(requested.status,202);const link=await app.link(),binding=cookieOf(requested);
 assert.equal((await app.get('/__dev/outbox')).status,404);
 assert.equal((await app.post('/auth/identity/email/confirm',{token:link.searchParams.get('token')})).status,400);
 const confirmed=await fetch(link,{method:'POST',redirect:'manual',headers:{origin:app.origin,'content-type':'application/x-www-form-urlencoded',cookie:binding},body:''});
 assert.equal(confirmed.status,303);assert.equal(confirmed.headers.get('location'),'/app/methods?from=oidc');const cookie=cookieOf(confirmed);
 const me=await(await app.get('/api/auth/me',{cookie})).json();assert.equal(me.user.email,app.vars.OWNER_EMAIL);assert.equal(me.isAdmin,false);
 const finished=await fetch(app.origin+'/setup',{method:'POST',redirect:'manual',headers:{origin:app.origin,'content-type':'application/x-www-form-urlencoded',cookie},body:'confirm=yes'});assert.equal(finished.status,303);
 assert.equal((await app.get('/app',{cookie})).status,200);
 assert.equal((await app.get('/app/people',{cookie})).status,403);
 assert.equal((await app.post('/api/auth/people/invite',{email:'intruder@example.com'},cookie)).status,403);
 // These inherited routes bypass Auth passkey policy if exposed by the seed.
 for(const path of ['/auth/operators','/auth/invite','/auth/operator/role','/auth/operator/status','/auth/domain-rules','/auth/magic-link','/auth/confirm']){
  assert.equal((await app.get(path,{cookie})).status,404,path);
  assert.equal((await app.post(path,{email:'intruder@example.com',role:'owner'},cookie)).status,404,path);
 }
 const register=await app.post('/auth/identity/passkeys/register/options',{},cookie);assert.equal(register.status,200,'first enrollment requires own Auth session');
 assert.equal((await app.post('/auth/identity/passkeys/register/options')).status,401);
 assert.equal((await app.get('/.well-known/openid-configuration')).status,200);
 const jwks=await(await app.get('/oidc/jwks')).json();assert.ok(jwks.keys.length>0,'discovery stages genuine encrypted signing key');assert.ok(jwks.keys.every(key=>!key.d));
 assert.equal((await app.post('/api/auth/keys/stage',{},cookie)).status,403);
 await app.post('/api/auth/signout',{},cookie);
 assert.equal((await app.get('/api/auth/me',{cookie})).status,401);
});

test('installation branding and custom attributes stay within the installation directory',async t=>{
 const app=await openApp();t.after(()=>app.close());await app.claim();
 const runtime={origin:app.origin,call:(path,{method='GET',data,cookie}={})=>method==='POST'?app.post(path,data,cookie):app.get(path,cookie?{cookie}:{})};
 const rootSignIn=await(await app.get('/signin')).text();
 assert.ok(rootSignIn.includes('Sign in to '+escapeHtml(branding.name)));
 assert.ok(rootSignIn.includes('/brand/palette.css'));
 if(branding.signInDescription)assert.ok(rootSignIn.includes(escapeHtml(branding.signInDescription)));
 const palette=await app.get('/brand/palette.css');assert.equal(palette.status,200);
 if(branding.primaryColor.toLowerCase()!=='#14536e')assert.ok((await palette.text()).includes(branding.primaryColor));
 const owner=await register(runtime,await app.signIn());
 const attribute={name:'installation_field',label:'Installation field',type:'text',visibility:'admin',createOnly:true};
 assert.equal((await app.post('/api/auth/directory/attributes',attribute,owner.cookie)).status,201);
 const created=await app.post('/api/auth/organizations/create',{name:'Separate employer'},owner.cookie);assert.equal(created.status,201);
 const prefix='/org/'+(await created.json()).id;
 const isolatedSignIn=await(await app.get(prefix+'/signin')).text();
 assert.ok(isolatedSignIn.includes('Sign in to Auth'));
 assert.ok(!isolatedSignIn.includes('/brand/palette.css'));
 assert.equal((await app.get(prefix+'/brand/palette.css')).status,404);
 assert.equal((await app.get(prefix+'/api/auth/directory',{cookie:owner.cookie})).status,401);
 const requested=await app.post(prefix+'/auth/identity/email/request',{email:app.vars.OWNER_EMAIL});assert.equal(requested.status,202);
 const link=await app.link(prefix),confirmPath=link.pathname+link.search;
 const isolatedConfirm=await(await app.get(confirmPath)).text();
 assert.ok(isolatedConfirm.includes('Continue to Auth'));
 assert.ok(!isolatedConfirm.includes('/brand/palette.css'));
 const confirmed=await app.post(link.pathname,{token:link.searchParams.get('token')},cookieOf(requested));assert.equal(confirmed.status,200);
 const isolatedRuntime={...runtime,call:(path,options)=>runtime.call(prefix+path,options)};
 const isolated=await register(isolatedRuntime,cookieOf(confirmed));
 const isolatedPeople=await app.get(prefix+'/api/auth/directory',{cookie:isolated.cookie});assert.equal(isolatedPeople.status,200);
 assert.ok(!(await isolatedPeople.json()).attributes.some(item=>item.key==='x.installation_field'));
 const localAttribute={...attribute,label:'Employer field'};
 assert.equal((await app.post(prefix+'/api/auth/directory/attributes',localAttribute,isolated.cookie)).status,201);
 const rootPeople=await app.get('/api/auth/directory',{cookie:owner.cookie});assert.equal(rootPeople.status,200);
 assert.equal((await rootPeople.json()).attributes.find(item=>item.key==='x.installation_field').label,'Installation field');
});

test("Auth archives preserve scoped erasure, approval state and country Activity",async t=>{
 t.diagnostic("owner erasure fences a pre-erasure rer archive with its later journal, restores anonymous evidence and resets the local installation");
 await checkErasureArchive(t);
 t.diagnostic("two-step approval evidence survives restore and new access requires fresh approvals");
 await checkApprovalArchive(t);
 t.diagnostic("OIDC country Activity survives a rer archive round trip and the restored country policy starts off");
 await checkCountryArchive(t);
});

async function checkErasureArchive(t) {
 const {erasurePortability,passwordPolicyPortability}=await import('./erasure-portability.mjs');
 await erasurePortability(t);
 await passwordPolicyPortability(t);
}

async function checkApprovalArchive(t) {
 const {requestPortability}=await import('./erasure-portability.mjs');await requestPortability(t);
}

async function checkCountryArchive(t) {
 const {countryPortability}=await import('./erasure-portability.mjs');await countryPortability(t);
}

import {continuityDrill} from './continuity-drill.mjs';
test('scheduled installation continuity drill restores an owner through real archive and local recovery commands without replaying authority',continuityDrill);
