import {all,one,fail,json,random,requireSession} from '../core.mjs';
import {authority,requireLocalEmail} from '../local-email.mjs';
import {factorCommit} from './writes.mjs';

const defaults={enabled:false,defaultPolicy:{minLength:12,required:[],lockoutAttempts:10,lockoutMinutes:15},groupPolicies:[]};
const defaultSettings=JSON.stringify(defaults);
const latest='SELECT revision,settings FROM auth_password_policy_versions ORDER BY sequence DESC LIMIT 1';
const latestRevision=`COALESCE((SELECT revision FROM (${latest})),'unpublished')`;
const settingsSource=`SELECT COALESCE(revision,'unpublished') AS revision,COALESCE(settings,?) AS settings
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
const activeWorkers=`p.status='active' AND ${workforcePasswordEligible('p')}
 AND NOT EXISTS(SELECT 1 FROM auth_onboarding WHERE person_id=p.id AND (start_at>? OR rescinded_at IS NOT NULL))`;

async function current(ctx) {
 const row=await one(ctx,settingsSource,defaultSettings);
 return {revision:row.revision,...JSON.parse(row.settings)};
}
export async function passwordsEnabled(ctx) {
 return (await current(ctx)).enabled;
}
export async function passwordRule(ctx,personId) {
 const row=await one(ctx,`SELECT config.*, ${matchingPolicy('config.settings','p.id')} AS matched
 FROM oa_operators p CROSS JOIN (${settingsSource}) config WHERE p.id=? AND ${activeWorkers}`,defaultSettings,personId,ctx.now());
 if(!row)return null;
 const {enabled,defaultPolicy}=JSON.parse(row.settings);
 return {enabled,revision:row.revision,policy:row.matched?JSON.parse(row.matched):defaultPolicy};
}

// A credential write's policy decision still has to hold after hashing finishes.
export function passwordRuleGuard(ctx,personId,rule) {
 return {clause:`EXISTS(SELECT 1 FROM oa_operators p CROSS JOIN (${latest}) config
 WHERE p.id=? AND ${activeWorkers} AND config.revision=?
 AND json_extract(${matchingPolicy('config.settings','p.id')},'$.groupId') IS ?)`,
 args:[personId,ctx.now(),rule.revision,rule.policy.groupId??null]};
}

function normalizeRule(raw) {
 if(!raw||typeof raw!=='object'||!Array.isArray(raw.required))fail('invalid_password_policy');
 const {minLength,lockoutAttempts,lockoutMinutes,required}=raw;
 for(const [value,min,max] of [[minLength,8,64],[lockoutAttempts,1,100],[lockoutMinutes,1,10080]]) {
  if(!Number.isSafeInteger(value)||value<min||value>max)fail('invalid_password_policy');
 }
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
const validGroups=`NOT EXISTS(SELECT 1 FROM json_each(?,'$.groupPolicies') rule
 WHERE NOT EXISTS(SELECT 1 FROM auth_groups WHERE id=json_extract(rule.value,'$.groupId')))`;

async function affectedPeople(ctx,settings) {
 return all(ctx,`SELECT p.id,p.email,p.display_name AS name,
 json_extract(${matchingPolicy('?','p.id')},'$.groupId') AS groupId
 FROM oa_operators p WHERE ${activeWorkers} ORDER BY p.email`,settings,ctx.now());
}

export async function passwordPolicyModel(ctx) {
 const config=await current(ctx);
 return {config,groups:await all(ctx,'SELECT id,name FROM auth_groups ORDER BY name'),
  people:await affectedPeople(ctx,JSON.stringify(config))};
}

export async function passwordPolicyAction(ctx,request,data,publish) {
 const s=await requireSession(ctx,request,true);
 if(publish)requireLocalEmail(ctx,s);
 const settings=normalizeSettings(data),encoded=JSON.stringify(settings);
 if(!(await one(ctx,`SELECT ${validGroups} AS valid`,encoded)).valid)fail('invalid_password_group');
 const published=await current(ctx);
 if(data.revision!==published.revision)fail('password_policy_changed',409);
 if(!publish)return json({people:await affectedPeople(ctx,encoded)});

 const guard=authority(ctx,s,['owner','admin']),revision=random();
 // Check the expected version and group existence in the same transaction as the audit.
 const writeGuard={clause:`${guard.clause} AND ${latestRevision}=? AND ${validGroups}`,
  args:[...guard.args,published.revision,encoded]};
 await factorCommit(ctx,s,writeGuard,'password_policy_published',(q,held)=>[
  q(`INSERT INTO auth_password_policy_versions(revision,settings) SELECT ?,? WHERE ${held}`,revision,encoded),
  ...(!settings.enabled?[q(`UPDATE auth_sessions SET revoked_at=? WHERE ${passwordSessions} AND revoked_at IS NULL AND ${held}`,ctx.now())]:[]),
 ],{authorityGuard:guard,subject:revision,conflict:'password_policy_changed'});
 return json({ok:true,revision});
}
