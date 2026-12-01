import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {ownerInstall,passkeyPerson,post,signInAgain} from './agents-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';

const path='/api/auth/devices',algorithm={name:'ECDSA',hash:'SHA-256'};
const digest=value=>createHash('sha256').update(value).digest('base64url');

async function signer() {
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const publicPoint=Buffer.from(await crypto.subtle.exportKey('raw',keys.publicKey));
 const id=digest(publicPoint.toString('base64url'));
 const sign=async fields=>Buffer.from(await crypto.subtle.sign(algorithm,keys.privateKey,Buffer.from(JSON.stringify(fields))));
 return {
  id,
  async pair({issuer,pairing}) {
   const signature=await sign(['run-auth-linux-pair-v1',issuer,pairing]);
   return {label:'Linux terminal',pairing,response:Buffer.concat([publicPoint,signature]).toString('base64url')};
  },
  async checkIn({issuer,pairing},issuedAt) {
   const pairingId=digest(pairing),signature=await sign(['run-auth-linux-check-in-v1',issuer,id,pairingId,issuedAt]);
   return {id,pairingId,issuedAt,signature:signature.toString('base64url')};
  },
 };
}

test('Linux device enrollment and signed check-ins stay bound to the browser session, account and organization',async t=>{
 const {r,owner}=await ownerInstall(t);
 const worker=await passkeyPerson(r,'employee','employee@example.com','member');
 const admin=await passkeyPerson(r,'admin','admin@example.com','admin');
 const connector=await signer();
 const call=(suffix,data,cookie)=>r.call(path+suffix,post(data,cookie));
 const inventory=async cookie=>(await (await r.call(path,{cookie})).json()).devices;
 const signedPairing=async cookie=>{
  const result=await call('/pair/start',{},cookie);
  assert.equal(result.status,200);
  return result.json();
 };
 const emailOnly=await emailSession(r,'employee@example.com');
 assert.equal((await call('/pair/start',{},emailOnly)).status,403);
 const pairing=await signedPairing(worker.cookie),proof=await connector.pair(pairing);
 const other=await signInAgain(r,worker,'employee@example.com');
 assert.equal((await call('/pair/finish',proof,other.cookie)).status,409,'even a second passkey session cannot finish the first session’s transaction');
 assert.equal((await call('/pair/finish',proof,worker.cookie)).status,201);
 assert.equal((await call('/pair/finish',proof,worker.cookie)).status,409);

 const checkIn=await connector.checkIn(pairing,r.now);
 assert.equal((await call('/check-in',{...checkIn,issuedAt:r.now+1})).status,403);
 const results=await Promise.all([call('/check-in',checkIn),call('/check-in',checkIn)]);
 assert.deepEqual(results.map(response=>response.status).sort(),[200,403]);
 assert.equal((await inventory(worker.cookie))[0].checked_at,r.now);
 assert.equal((await inventory(other.cookie))[0].current_session,0);
 assert.equal((await inventory(other.cookie))[0].pairing_id,null);
 assert.equal((await call('/revoke',{id:connector.id},worker.cookie)).status,403);
 assert.equal((await call('/remove',{id:connector.id},admin.cookie)).status,404);

 const created=await r.call('/api/auth/organizations/create',post({name:'Other employer'},owner.cookie));
 assert.equal(created.status,201);
 const organization='/org/'+(await created.json()).id;
 const tenant={origin:r.origin,mails:()=>r.mails(),call:(suffix,options)=>r.call(organization+suffix,options)};
 const administrator=await register(tenant,await emailSession(tenant,'owner@example.com'));
 assert.deepEqual((await (await tenant.call(path,{cookie:administrator.cookie})).json()).devices,[]);
 assert.equal((await tenant.call(path+'/revoke',post({id:connector.id},administrator.cookie))).status,404);
 assert.equal((await tenant.call(path+'/check-in',post(checkIn))).status,403);
 assert.equal((await inventory(owner.cookie))[0].revoked_at,null);
 const tenantPair=(await (await tenant.call(path+'/pair/start',post({},administrator.cookie))).json());
 assert.equal((await tenant.call(path+'/pair/finish',post(await connector.pair(tenantPair),administrator.cookie))).status,201);
 assert.equal((await tenant.call(path+'/check-in',post(await connector.checkIn(tenantPair,r.now)))).status,200);
 assert.equal((await inventory(worker.cookie))[0].pairing_id,digest(pairing.pairing));

 const renewed=await signedPairing(other.cookie);
 assert.equal((await call('/pair/finish',await connector.pair(renewed),other.cookie)).status,201);
 assert.equal((await inventory(worker.cookie))[0].current_session,0);
 assert.equal((await inventory(other.cookie))[0].checked_at,null);
 r.now+=1000;
 assert.equal((await call('/check-in',await connector.checkIn(pairing,r.now))).status,403,'the previous pairing cannot check in even with a new signature');
 assert.equal((await call('/check-in',await connector.checkIn(renewed,r.now))).status,200);
 assert.equal((await call('/revoke',{id:connector.id},admin.cookie)).status,200);
 const latest=await signedPairing(other.cookie);
 assert.equal((await call('/pair/finish',await connector.pair(latest),other.cookie)).status,409);
 assert.equal((await tenant.call(path+'/check-in',post(await connector.checkIn(tenantPair,r.now)))).status,200);

 const ownerConnector=await signer(),ownerPair=await signedPairing(owner.cookie);
 assert.equal((await call('/pair/finish',await ownerConnector.pair(ownerPair),owner.cookie)).status,201);
 const visible=(await inventory(admin.cookie)).find(device=>device.id===ownerConnector.id);
 assert.equal(visible.can_revoke,false);
 assert.equal(visible.pairing_id,null);
 const denied=await call('/revoke',{id:ownerConnector.id},admin.cookie);
 assert.equal(denied.status,403);
 assert.equal((await denied.json()).error,'lower_rank_required');
 assert.equal((await call('/check-in',await ownerConnector.checkIn(ownerPair,r.now))).status,200);
 assert.equal((await call('/remove',{id:ownerConnector.id},owner.cookie)).status,200);
});
