import {all,b64,one,fail,json,random,requireSession,unb64,utf8} from '../core.mjs';
import {authority,requireLocalEmail} from '../local-email.mjs';
import {domainPermissionGuard} from '../domains/ownership.mjs';
import {factorCommit} from './writes.mjs';

const defaults={enabled:false,defaultPolicy:{minLength:12,required:[],lockoutAttempts:10,lockoutMinutes:15},groupPolicies:[]};
const defaultSettings=JSON.stringify(defaults);
const latest='SELECT revision,settings FROM auth_password_policy_versions ORDER BY sequence DESC LIMIT 1';
export const recoveryDefaultClause="EXISTS(SELECT 1 FROM auth_settings WHERE key='workforce_passwords' AND value='on')";
const fallbackRevision=`CASE WHEN ${recoveryDefaultClause} THEN 'recovery-default' ELSE 'unpublished' END`;
const latestRevision=`COALESCE((SELECT revision FROM (${latest})),${fallbackRevision})`;
const settingsSource=`SELECT COALESCE(revision,${fallbackRevision}) AS revision,COALESCE(settings,CASE WHEN ${recoveryDefaultClause} THEN json_set(?,'$.enabled',json('true'),'$.defaultPolicy.lockoutMinutes',NULL) ELSE ? END) AS settings
 FROM (SELECT 1) LEFT JOIN (${latest}) ON TRUE`;

export const passwordCharacters={
 lowercase:/\p{Ll}/u,uppercase:/\p{Lu}/u,digit:/\p{Nd}/u,symbol:/[\p{P}\p{S}]/u,
};
export const passwordSessions=`amr LIKE '%"pwd"%'`;

// Array order is priority. Live directory memberships drive both preview and enforcement.
const matchingPolicy=(settings,person)=>`(SELECT rule.value FROM json_each(${settings},'$.groupPolicies') rule
 JOIN auth_groups g ON g.id=json_extract(rule.value,'$.groupId')
 JOIN auth_group_members m ON m.group_id=g.id AND m.person_id=${person}
 ORDER BY rule.key LIMIT 1)`;
const workforcePasswordEligible=person=>`${person}.role='member'
 AND NOT EXISTS(SELECT 1 FROM auth_role_grants WHERE person_id=${person}.id AND revoked_at IS NULL)`;
function activeWorkers(ctx) {
 const domain="substr(p.email,instr(p.email,'@')+1)";
 const permission=domainPermissionGuard(ctx,domain);
 return {clause:`p.status='active' AND ${workforcePasswordEligible('p')}
  AND NOT EXISTS(SELECT 1 FROM auth_onboarding WHERE person_id=p.id AND (start_at>? OR rescinded_at IS NOT NULL))
  AND NOT EXISTS(SELECT 1 FROM oa_domain_rules WHERE domain=${domain})
  AND ${permission.clause}`,args:[ctx.now(),...permission.args]};
}

async function current(ctx) {
 const row=await one(ctx,settingsSource,defaultSettings,defaultSettings);
 return {revision:row.revision,...JSON.parse(row.settings)};
}
export async function passwordPolicyPublished(ctx) {
 return Boolean(await one(ctx,`SELECT 1 WHERE EXISTS(SELECT 1 FROM auth_password_policy_versions) OR ${recoveryDefaultClause}`));
}
export async function passwordsEnabled(ctx) {
 return (await current(ctx)).enabled;
}
export async function passwordRule(ctx,personId) {
 const workers=activeWorkers(ctx);
 const row=await one(ctx,`SELECT config.*, ${matchingPolicy('config.settings','p.id')} AS matched
 FROM oa_operators p CROSS JOIN (${settingsSource}) config WHERE p.id=? AND ${workers.clause}`,defaultSettings,defaultSettings,personId,...workers.args);
 if(!row)return null;
 const {enabled,defaultPolicy}=JSON.parse(row.settings);
 return {enabled,revision:row.revision,policy:row.matched?JSON.parse(row.matched):defaultPolicy};
}

// A credential write's policy decision still has to hold after hashing finishes.
export function passwordRuleGuard(ctx,personId,rule) {
 const workers=activeWorkers(ctx);
 return {clause:`EXISTS(SELECT 1 FROM oa_operators p CROSS JOIN (${settingsSource}) config
 WHERE p.id=? AND ${workers.clause} AND config.revision=? AND json_extract(config.settings,'$.enabled')=1
 AND json_extract(${matchingPolicy('config.settings','p.id')},'$.groupId') IS ?)`,
 args:[defaultSettings,defaultSettings,personId,...workers.args,rule.revision,rule.policy.groupId??null]};
}

function normalizeRule(raw) {
 if(!raw||typeof raw!=='object'||!Array.isArray(raw.required))fail('invalid_password_policy');
 const {minLength,lockoutAttempts,lockoutMinutes,required}=raw;
 for(const [value,min,max] of [[minLength,8,64],[lockoutAttempts,1,100]]) {
  if(!Number.isSafeInteger(value)||value<min||value>max)fail('invalid_password_policy');
 }
 if(lockoutMinutes!==null&&(!Number.isSafeInteger(lockoutMinutes)||lockoutMinutes<1||lockoutMinutes>10080))fail('invalid_password_policy');
 if(required.some(value=>typeof value!=='string'||!Object.hasOwn(passwordCharacters,value)))fail('invalid_password_policy');
 return {minLength,required:Object.keys(passwordCharacters).filter(value=>required.includes(value)),lockoutAttempts,lockoutMinutes};
}
function normalizeSettings(raw) {
 if(typeof raw?.enabled!=='boolean'||!Array.isArray(raw.groupPolicies))fail('invalid_password_policy');
 const defaultPolicy=normalizeRule(raw.defaultPolicy);
 const groupPolicies=raw.groupPolicies.map(group=>{
  if(typeof group?.groupId!=='string'||!group.groupId)fail('invalid_password_group');
  return {groupId:group.groupId,...normalizeRule(group)};
 });
 if(new Set(groupPolicies.map(group=>group.groupId)).size!==groupPolicies.length)fail('invalid_password_group');
 return {enabled:raw.enabled,defaultPolicy,groupPolicies};
}
const affectedPeople=workers=>`SELECT p.id,p.email,p.display_name AS name,
 json_extract(${matchingPolicy('?','p.id')},'$.groupId') AS groupId
 FROM oa_operators p WHERE ${workers.clause} ORDER BY p.email`;
const assignmentSnapshot=workers=>`SELECT json_group_array(json_object('id',id,'email',email,'name',name,'groupId',groupId)) AS people
 FROM (${affectedPeople(workers)})`;

async function previewKey(ctx) {
 return crypto.subtle.importKey('raw',utf8.encode(ctx.secret),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}
function previewPayload(ctx,s,revision,settings,groups,people) {
 return utf8.encode(JSON.stringify(['auth-password-preview-v1',ctx.issuer,s.id,revision,settings,groups,people]));
}
async function validPreview(key,proof,payload) {
 if(typeof proof!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(proof))return false;
 return crypto.subtle.verify('HMAC',key,unb64(proof),payload);
}

export async function passwordPolicyModel(ctx) {
 const config=await current(ctx),workers=activeWorkers(ctx);
 return {config,groups:await all(ctx,'SELECT id,name FROM auth_groups ORDER BY name'),
  people:await all(ctx,affectedPeople(workers),JSON.stringify(config),...workers.args)};
}

export async function passwordPolicyAction(ctx,request,data,publish) {
 const s=await requireSession(ctx,request,true);
 if(publish)requireLocalEmail(ctx,s);
 const settings=normalizeSettings(data),encoded=JSON.stringify(settings);
 const published=await current(ctx);
 if(data.revision!==published.revision)fail('password_policy_changed',409);
 const groupSnapshot=`SELECT json_group_array(json_array(id,name)) AS groups FROM (
  SELECT g.id,g.name FROM json_each(?,'$.groupPolicies') rule
  JOIN auth_groups g ON g.id=json_extract(rule.value,'$.groupId') ORDER BY rule.key)`;
 const workers=activeWorkers(ctx),snapshot=assignmentSnapshot(workers);
 const [assignments,groupLabels,key]=await Promise.all([
  one(ctx,snapshot,encoded,...workers.args),one(ctx,groupSnapshot,encoded),previewKey(ctx),
 ]);
 const groups=JSON.parse(groupLabels.groups);
 if(groups.length!==settings.groupPolicies.length)fail('invalid_password_group');
 const payload=previewPayload(ctx,s,published.revision,encoded,groupLabels.groups,assignments.people);
 if(!publish)return json({people:JSON.parse(assignments.people),groups,previewProof:b64(await crypto.subtle.sign('HMAC',key,payload))});
 if(!await validPreview(key,data.previewProof,payload))fail('password_preview_required',409);

 const guard=authority(ctx,s,['owner','admin']),revision=random();
 const liveWorkers=activeWorkers(ctx);
 // A policy version must commit against the same people and groups the administrator reviewed.
 const writeGuard={clause:`${guard.clause} AND ${latestRevision}=?
  AND (${groupSnapshot})=? AND (${assignmentSnapshot(liveWorkers)})=?`,
  args:[...guard.args,published.revision,encoded,groupLabels.groups,encoded,...liveWorkers.args,assignments.people]};
 await factorCommit(ctx,s,writeGuard,'password_policy_published',(q,held)=>[
  q(`INSERT INTO auth_password_policy_versions(revision,settings) SELECT ?,? WHERE ${held}`,revision,encoded),
  ...(!settings.enabled||['unpublished','recovery-default'].includes(published.revision)?[q(`UPDATE auth_sessions SET revoked_at=? WHERE ${passwordSessions} AND revoked_at IS NULL AND ${held}`,ctx.now())]:[]),
 ],{authorityGuard:guard,subject:revision,conflict:'password_preview_required'});
 return json({ok:true,revision});
}
