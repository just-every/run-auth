import assert from 'node:assert/strict';
import {emailSession} from '../runtime.mjs';
import {register} from '../webauthn.mjs';
import {AUTH_ORIGIN,APP_ORIGIN} from './origins.mjs';
import {openLink} from './runtime.mjs';

export async function employeeBaseLink(t,options) {
 const setupToken=crypto.randomUUID();
 const r=await openLink({...options,appSetupToken:setupToken});t.after(()=>r.close());
 await r.person('owner','owner@example.com','owner');
 const owner=await register(r,await emailSession(r,'owner@example.com'));
 assert.equal((await r.call('/.well-known/openid-configuration')).status,200);
 // Use the published signing key without waiting out its cache lifetime.
 await r.db.prepare('UPDATE auth_signing_keys SET use_after=?').bind(Date.now()-1).run();

 const proof=await r.call('/api/auth/apps/link-token',{method:'POST',data:{origin:APP_ORIGIN},cookie:owner.cookie});
 assert.equal(proof.status,201);
 const {token}=await proof.json(),contract='oidc-provider@1';
 assert.equal((await r.send(APP_ORIGIN+'/auth/dependencies/setup',{method:'POST',json:{issuer:AUTH_ORIGIN,interface:contract,token:setupToken}})).status,200);
 assert.equal((await r.send(APP_ORIGIN+'/auth/bootstrap',{method:'POST',json:{token:setupToken,displayName:'Owner'}})).status,303);
 const linked=await r.send(AUTH_ORIGIN+'/oidc/link/initiate',{method:'POST',json:{origin:APP_ORIGIN,interface:contract,token},cookies:false});
 assert.equal(linked.status,200,await linked.clone().text());
 const {client_id:id}=await linked.json();

 const email='erin@example.com';
 const invited=await r.send(APP_ORIGIN+'/auth/invite',{method:'POST',json:{email,displayName:'Erin Example'}});
 assert.equal(invited.status,202,await invited.clone().text());
 assert.equal((await r.call('/api/auth/people/invite',{method:'POST',data:{email,name:'Erin Example'},cookie:owner.cookie})).status,201);
 const employeeCookie=await emailSession(r,email);
 r.jar[APP_ORIGIN].clear();r.jar[AUTH_ORIGIN].set(...employeeCookie.split('='));

 return {r,id,email,ownerCookie:owner.cookie,employeeCookie,async signInToBase(){
  const signedIn=await r.follow(APP_ORIGIN+'/auth/oidc/auth/start',{method:'POST',json:{returnTo:'/'}});
  assert.equal(signedIn.status,200,await signedIn.clone().text());
  const session=await r.send(APP_ORIGIN+'/auth/session');
  assert.equal(session.status,200);
  assert.equal((await session.json()).operator.email,email);
 }};
}
