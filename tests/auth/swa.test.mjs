import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {activity,ownerInstall,post} from './agents-helpers.mjs';
import {emailSession} from './runtime.mjs';
import {register} from './webauthn.mjs';
import {portableTables} from '../../src/auth/stores.mjs';

test('password-only credentials are individual, encrypted, tenant-bound and reauthorized at release',async t=>{
 const {r,owner}=await ownerInstall(t);
 const command=(path,data,cookie=owner.cookie,extra={})=>r.call('/api/auth/'+path,{...post(data,cookie),...extra});
 const recipe={name:'Inventory',launchUrl:'https://stock.example.com/signin',usernameSelector:'#username',passwordSelector:'#password'};
 const created=await command('company-apps/swa/create',recipe);
 assert.equal(created.status,201);
 const {id:appId}=await created.json();
 assert.equal((await command('company-apps/swa/create',recipe)).status,409);
 assert.equal((await command('company-apps/swa/create',{...recipe,launchUrl:'http://stock.example.com/'})).status,400);
 assert.equal((await command('company-apps/swa/create',{...recipe,name:{trim:42}})).status,400);
 assert.equal((await r.call('/api/auth/company-apps/metadata?id='+appId,{cookie:owner.cookie})).status,404);

 for(const id of ['employee','colleague'])await r.person(id,id+'@example.com');
 const employee=await emailSession(r,'employee@example.com');
 const colleague=await emailSession(r,'colleague@example.com');
 const own={username:'inventory-'+randomBytes(6).toString('hex'),password:randomBytes(24).toString('base64url')+' '};
 assert.equal((await command('launcher/swa/save',{appId,...own},employee)).status,403);
 assert.equal((await command('company-apps/swa/create',recipe,employee)).status,403);
 const grant=(principalId)=>command('company-apps/assign',{appId,principalType:'person',principalId,role:'operator'});
 assert.equal((await grant('employee')).status,200);
 assert.equal((await grant('colleague')).status,200);
 assert.equal((await r.call('/api/auth/launcher/open?id='+appId,{cookie:employee})).status,404);
 const saved=await command('launcher/swa/save',{appId,...own,personId:'colleague'},employee);
 assert.equal(saved.status,200);
 assert.ok(!(await saved.text()).includes(own.password));
 const stored=await r.db.prepare('SELECT * FROM auth_swa_credentials').first();
 assert.equal(stored.person_id,'employee');
 assert.match(stored.sealed_credential,/^[\w-]+\.[\w-]+$/);
 assert.ok(!JSON.stringify(stored).includes(own.username)&&!JSON.stringify(stored).includes(own.password));
 assert.ok(!portableTables().includes('auth_swa_credentials'));
 assert.ok(portableTables().includes('auth_swa_apps'));
 const open=await r.call('/api/auth/launcher/open?id='+appId,{cookie:employee});
 assert.equal(open.status,303);
 assert.equal(open.headers.get('location'),recipe.launchUrl);

 const fill={pageUrl:recipe.launchUrl};
 assert.equal((await command('launcher/swa/fill',fill,colleague)).status,404);
 assert.equal((await command('launcher/swa/fill',fill,employee,{headers:{origin:'https://stock-lookalike.example.com'}})).status,403);
 assert.equal((await command('launcher/swa/fill',{pageUrl:'https://stock.example.com:8443/signin'},employee)).status,403);
 const response=await command('launcher/swa/fill',fill,employee);
 assert.equal(response.status,200);
 assert.equal(response.headers.get('cache-control'),'no-store');
 const credential=await response.json();
 assert.equal(credential.pageUrl,recipe.launchUrl);
 assert.ok(credential.username===own.username&&credential.password===own.password);
 for(const [path,cookie] of [['launcher',employee],['company-apps',owner.cookie]]) {
  const model=await r.call('/api/auth/'+path,{cookie});
  assert.equal(model.status,200);
  const content=await model.text();
  assert.ok(!content.includes(own.username)&&!content.includes(own.password)&&!content.includes(stored.sealed_credential));
 }

 const org=await (await command('organizations/create',{name:'Isolated company'})).json();
 const scoped={origin:r.origin,mails:()=>r.mails(),call:(path,options)=>r.call('/org/'+org.id+path,options)};
 const isolatedOwner=await register(scoped,await emailSession(scoped,'owner@example.com'));
 const isolatedApp=await scoped.call('/api/auth/company-apps/swa/create',post(recipe,isolatedOwner.cookie));
 assert.equal(isolatedApp.status,201,'another company can configure the same URL independently');
 assert.equal((await scoped.call('/api/auth/launcher/swa/fill',post(fill,employee))).status,401);
 assert.equal((await scoped.call('/api/auth/launcher/swa/fill',post(fill,isolatedOwner.cookie))).status,403);

 // Publish a valid reduction, then invalidate the role order as release commits.
 const order=await command('reviews/role-order',{appId,roles:[{role:'viewer',level:0},{role:'operator',level:1}]});
 assert.equal(order.status,200);
 const {revision}=await order.json();
 await r.db.batch([
  r.db.prepare("INSERT INTO auth_decision_operations(id,actor_id,session_id,kind,target_id,operation,person_id,reason,created_at) VALUES('test-reduction','owner','test','review',?,'reduce','employee','fixture',?)").bind(appId,r.now),
  r.db.prepare("INSERT INTO auth_app_reductions VALUES(?,'employee','viewer',?,'test-reduction',?)").bind(appId,revision,r.now),
 ]);
 const racedFill=sql=>command('launcher/swa/fill',fill,employee,{onboardingRace:{
  prefix:'INSERT INTO auth_activity(actor_id,event,subject_id,created_at)\n  SELECT',sql,
 }});
 assert.equal((await racedFill("UPDATE auth_app_role_order SET revision='replaced'")).status,403,'an invalidated reduction refuses release');
 await r.db.prepare("DELETE FROM auth_app_reductions WHERE person_id='employee'").run();

 const refused=await racedFill("DELETE FROM auth_app_assignments WHERE principal_id='employee'");
 assert.equal(refused.status,403,'a simultaneous unassignment wins before release');
 const audit=await activity(r,'swa_credential_released');
 assert.deepEqual(audit.map(row=>[row.actor_id,row.subject_id,row.detail]),[['employee',appId,null]]);
 assert.equal((await command('launcher/swa/fill',fill,employee)).status,403);
 assert.equal((await r.call('/api/auth/launcher/open?id='+appId,{cookie:employee})).status,403);
});
