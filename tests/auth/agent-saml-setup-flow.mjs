import assert from 'node:assert/strict';
import {SAML} from '@node-saml/node-saml';
import {hash} from '../../src/auth/core.mjs';
import {emailSession,migrateSamlSetup,openRuntime} from './runtime.mjs';
import {authenticator,register} from './webauthn.mjs';
import {activity,approvalProof,approve,mint,ownerInstall,passkeyPerson,post,preparer,signInAgain} from './agents-helpers.mjs';
import {posted} from './saml-helpers.mjs';

const ENTITY='https://expenses.example.test/saml';
const ACS='https://expenses.example.test/acs';
const metadata=`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${ENTITY}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${ACS}" index="0" />
  </SPSSODescriptor>
</EntityDescriptor>`;
const draft={kind:'create_saml_app',name:'Expenses',metadata,reason:'Onboard the expense service'};
const mintSetup=(r,cookie)=>r.call('/api/auth/agents/mint',post({label:'Expenses agent',samlEntityId:ENTITY},cookie));
const fileSetup=(r,key,fields={})=>preparer(r,key,{method:'POST',data:{...draft,...fields}});
async function result(response,status) {
 assert.equal(response.status,status);
 return response.json();
}
async function companyApps(r,cookie) {
 return (await result(await r.call('/api/auth/company-apps',{cookie}),200)).companyApps;
}

export async function scopedSamlSetupFlow(t) {
 const {r,owner}=await ownerInstall(t);
 const admin=await passkeyPerson(r,'admin','admin@example.com','admin');
 const emailOnly=await emailSession(r,'owner@example.com');
 assert.equal((await result(await mintSetup(r,emailOnly),403)).error,'passkey_admin_required');
 assert.equal((await result(await mintSetup(r,admin.cookie),403)).error,'owner_required');
 const general=await mint(r,owner.cookie),{key,id:keyId}=await result(await mintSetup(r,owner.cookie),201);
 const inventory=await result(await preparer(r,key),200);
 assert.deepEqual(Object.keys(inventory).sort(),['generatedAt','key','proposalKinds','proposals']);
 assert.equal(inventory.key.samlEntityId,ENTITY);
 assert.deepEqual(inventory.proposalKinds,['create_saml_app']);
 assert.equal((await result(await fileSetup(r,general),403)).error,'preparer_scope_refused');
 assert.equal((await result(await fileSetup(r,key,{kind:'invite_person'}),403)).error,'preparer_scope_refused');
 assert.equal((await result(await fileSetup(r,key,{metadata:metadata.replace(ENTITY,'https://other.example.test/saml')}),403)).error,'preparer_scope_refused');
 assert.equal((await result(await fileSetup(r,key,{metadata:metadata.replace(ACS,'http://expenses.example.test/acs')}),400)).error,'invalid_acs_url');
 assert.equal((await result(await fileSetup(r,key,{metadata:'<!DOCTYPE EntityDescriptor>'+metadata}),400)).error,'invalid_saml_xml');
 assert.equal((await result(await fileSetup(r,key,{metadata:metadata.replace('index="0"','index="65536"')}),400)).error,'invalid_acs_index');
 assert.equal((await result(await fileSetup(r,key,{metadata:metadata.replace('WantAssertionsSigned="true"','WantAssertionsSigned="yes"')}),400)).error,'invalid_metadata_boolean');
 assert.equal((await result(await fileSetup(r,key,{metadata:metadata.replace('WantAssertionsSigned="true"','AuthnRequestsSigned="1"')}),400)).error,'signing_certificate_required');
 assert.equal((await result(await fileSetup(r,key,{attributes:[{name:'groups',source:'groups'}]}),400)).error,'invalid_saml_setup_fields');
 assert.equal((await result(await r.call('/api/auth/agents/renew',post({keyId},admin.cookie)),403)).error,'owner_required');
 assert.equal((await result(await preparer(r,key),200)).proposals.length,0);

 const filed=await result(await fileSetup(r,key),201);
 assert.equal(filed.status,'pending');
 assert.deepEqual(filed.effect.samlSetup.acs,[{url:ACS,binding:'post',index:0,isDefault:false}]);
 assert.equal(filed.effect.samlSetup.sign,'both');
 assert.deepEqual(await companyApps(r,owner.cookie),[]);
 const review=await result(await r.call('/api/auth/agents?proposal='+filed.id,{cookie:owner.cookie}),200);
 assert.equal(review.proposal.unchanged,true);
 assert.deepEqual(review.proposal.effect,filed.effect);
 assert.equal((await result(await approve(r,admin,filed.id),403)).error,'owner_required');
 assert.equal((await result(await approve(r,{cookie:emailOnly,key:owner.key},filed.id),403)).error,'passkey_admin_required');

 r.now+=9*60000;
 const proof=await approvalProof(r,owner,filed.id);
 r.now+=60000;
 assert.equal((await result(await r.call('/api/auth/agents/approve',proof.request),403)).error,'local_email_step_up_required');
 assert.deepEqual(await companyApps(r,owner.cookie),[]);

 const returning=await signInAgain(r,owner,'owner@example.com');
 const existing=await result(await r.call('/api/auth/company-apps/create',post({name:'Existing expense app',entityId:ENTITY,acsUrl:ACS},returning.cookie)),201);
 const stale=await result(await approve(r,returning,filed.id),409);
 assert.equal(stale.error,'proposal_stale');
 const apps=await companyApps(r,returning.cookie);
 assert.deepEqual(apps.map(a=>[a.id,a.name,a.version]),[[existing.id,'Existing expense app',1]]);
 assert.equal((await result(await preparer(r,key),200)).proposals[0].outcome.reason,'stale');
 assert.equal((await activity(r,'agent_proposal_done')).length,0);
}

export async function legacyEmployerSamlSetupFlow(t) {
 const r=await openRuntime({legacyAgentSchema:true});t.after(()=>r.close());
 r.now=Date.now();
 const owner=await passkeyPerson(r,'owner','owner@example.com','owner');
 const org=await result(await r.call('/api/auth/organizations/create',post({name:'Expenses Company'},owner.cookie)),201);
 const prefix='/org/'+org.id,client={origin:r.origin,call:(path,options)=>r.call(prefix+path,options),mails:()=>r.mails()};
 const admin=await register(client,await emailSession(client,'owner@example.com'),authenticator(r.origin,{counting:false}));
 // Seed the legacy rows as they were stored before the migration.
 const previousKey='authprep_'+crypto.randomUUID().replaceAll('-','')+'a'.repeat(11);
 await r.db.prepare(`INSERT INTO org_${org.id}_auth_agent_keys (id,label,secret_hash,owner_id,owner_version,created_at,expires_at) SELECT 'old-key','Old key',?,id,version,?,? FROM org_${org.id}_oa_operators WHERE role='owner'`)
  .bind(await hash(previousKey),r.now,r.now+86400000).run();
 await r.db.prepare(`INSERT INTO org_${org.id}_auth_agent_proposals(id,key_id,kind,target,params,reason,effect,target_state,state_digest,created_at,expires_at) VALUES('old-proposal','old-key','invite_person','old@example.com','{}','Existing decision','{}','{}','old-state',?,?)`)
  .bind(r.now,r.now+86400000).run();
 await migrateSamlSetup(r.db);
 const [inventory,review]=await Promise.all([
  preparer(client,previousKey).then(response=>result(response,200)),
  client.call('/api/auth/agents',{cookie:admin.cookie}).then(response=>result(response,200)),
 ]);
 assert.equal(inventory.proposals[0].id,'old-proposal');
 assert.equal(review.proposals[0].id,'old-proposal');

 const {key}=await result(await mintSetup(client,admin.cookie),201);
 assert.equal((await preparer(r,key)).status,401);
 assert.equal((await mintSetup(client,owner.cookie)).status,401);
 const first=await result(await fileSetup(client,key),201),second=await result(await fileSetup(client,key),201);
 assert.equal(first.redirect,prefix+'/app/agents?proposal='+first.id);
 assert.deepEqual(await companyApps(client,admin.cookie),[]);
 const proofs=[await approvalProof(client,admin,first.id),await approvalProof(client,admin,second.id)];
 const barrier={name:'two SAML proposals for one entity',size:2};
 const outcomes=await Promise.all(proofs.map(proof=>client.call('/api/auth/agents/approve',{...proof.request,barrier})));
 assert.deepEqual(outcomes.map(response=>response.status).sort(),[200,409]);
 assert.equal((await outcomes.find(response=>response.status===409).json()).error,'proposal_stale');
 const {companyApps:apps,idp}=await result(await client.call('/api/auth/company-apps',{cookie:admin.cookie}),200);
 assert.deepEqual(apps.map(a=>[a.entityId,a.name,a.assignments]),[[ENTITY,'Expenses',[]]]);
 assert.deepEqual(await companyApps(r,owner.cookie),[]);

 const issuer=r.origin+prefix;
 assert.deepEqual(idp,{entityId:issuer+'/saml/metadata',metadataUrl:issuer+'/saml/metadata',ssoUrl:issuer+'/saml/sso',sloUrl:issuer+'/saml/slo'});
 const published=await r.call(new URL(idp.metadataUrl).pathname);
 assert.equal(published.status,200);
 const xml=await published.text();
 assert.ok(xml.includes(`entityID="${idp.entityId}"`));
 assert.ok(xml.includes(`Location="${idp.ssoUrl}"`));
 const idpCert=[...xml.matchAll(/<ds:X509Certificate>([^<]+)</g)].map(match=>match[1]);
 assert.ok(idpCert.length);
 const sp=new SAML({entryPoint:idp.ssoUrl,issuer:ENTITY,audience:ENTITY,callbackUrl:ACS,idpIssuer:idp.entityId,idpCert,identifierFormat:null,disableRequestedAuthnContext:true,wantAssertionsSigned:true,wantAuthnResponseSigned:true,validateInResponseTo:'always'});
 const employeeEmail='employee@example.com';
 await result(await client.call('/api/auth/people/invite',post({email:employeeEmail},admin.cookie)),201);
 const employee=await emailSession(client,employeeEmail);
 const {user}=await result(await client.call('/api/auth/me',{cookie:employee}),200);
 const request=async()=>new URL(await sp.getAuthorizeUrlAsync('',undefined,{}));
 const unassigned=await request();
 assert.equal((await r.call(unassigned.pathname+unassigned.search,{cookie:employee})).status,403);
 await result(await client.call('/api/auth/company-apps/assign',post({appId:apps[0].id,principalType:'person',principalId:user.id},admin.cookie)),200);
 const signedIn=await request();
 assert.equal((await r.call('/saml/sso'+signedIn.search,{cookie:owner.cookie})).status,400);
 const response=await posted(await r.call(signedIn.pathname+signedIn.search,{cookie:employee}));
 const {profile}=await sp.validatePostResponseAsync({SAMLResponse:response.SAMLResponse});
 assert.equal(profile.issuer,idp.entityId);
 assert.equal(profile.email,employeeEmail);
}
