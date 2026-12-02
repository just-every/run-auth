// The collection bodies are Okta's Management API JSON. The bundle only
// labels each saved response with the endpoint it came from.
import {fail} from '../core.mjs';
import {STANDARD} from '../workforce/people/fields.mjs';
import {addressOf,FORMULA,mailboxOf,MAX_ROWS} from './parse.mjs';

const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const present=value=>value!==null&&value!==undefined&&value!=='';
const idPattern=/^[a-zA-Z0-9_-]{1,128}$/;
const userStates=new Set(['STAGED','PROVISIONED','ACTIVE','RECOVERY','LOCKED_OUT','PASSWORD_EXPIRED','SUSPENDED','DEPROVISIONED']);
const endpoints={
 '/api/v1/users':'users',
 '/api/v1/groups':'groups',
 '/api/v1/apps':'apps',
};
const categories=['users','groups','memberships','apps','appUserAssignments','appGroupAssignments'];
const profileFields={title:'title',department:'department',city:'location'};
function isoTime(value) {
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value))return null;
 const day=value.slice(0,10),calendar=new Date(day+'T00:00:00Z'),instant=Date.parse(value);
 return Number.isFinite(instant)&&Number.isFinite(+calendar)&&calendar.toISOString().startsWith(day)?instant:null;
}
const label=(value,max)=>typeof value==='string'&&value.trim()&&value.length<=max&&!/[\x00-\x1f\x7f]/.test(value)?value:null;
const asciiFold=value=>value.replace(/[A-Z]/g,ch=>ch.toLowerCase());
const issue=(field,reason)=>({field,reason});

function userOf(row,local) {
 const profile=object(row.profile)?row.profile:{};
 const address=present(profile.email)?profile.email:profile.login;
 const {email,problem}=addressOf(address);
 const reasons=[];
 if(typeof address!=='string'||address.trim().length>254||/[\x00-\x1f\x7f]/.test(address)||problem||!email)reasons.push(problem||'invalid_email');
 else if(!local&&/\.(localhost|test|invalid)$/.test(email))reasons.push('refused_domain');
 if(!object(row.profile))reasons.push('missing_okta_profile');
 if(!userStates.has(row.status))reasons.push('unknown_okta_user_status');
 const transitioning=present(row.transitioningToStatus);
 const status=row.status==='ACTIVE'&&!transitioning?'active':'inactive';
 const terminatedAt=row.status==='DEPROVISIONED'?isoTime(row.statusChanged):null;
 const state=status==='active'?'active':terminatedAt!==null?'terminated':'suspended';
 const changes=[];
 if(transitioning)changes.push(issue('transitioningToStatus','okta_status_held_inactive'));
 if(!['ACTIVE','SUSPENDED'].includes(row.status)&&state!=='terminated')changes.push(issue('status','okta_status_held_inactive'));
 if(present(address)&&email!==address)changes.push(issue('profile.email','normalized_address'));
 if(!present(profile.email)&&present(profile.login))changes.push(issue('profile.login','used_as_email'));
 if(!present(profile.displayName)&&(present(profile.firstName)||present(profile.lastName)))changes.push(issue('profile.firstName/profile.lastName','combined_as_display_name'));
 const parts=[profile.firstName,profile.lastName].filter(value=>typeof value==='string'&&value.trim()).join(' ');
 // A shortened fallback must end on a complete Unicode character.
 const fallback=email?.slice(0,STANDARD.name.max).replace(/[\uD800-\uDBFF]$/u,'')??null;
 const name=label(profile.displayName,STANDARD.name.max)||label(parts,STANDARD.name.max)||fallback;
 if(name===fallback&&fallback!==email)changes.push(issue('profile.displayName','derived_display_name_shortened'));
 if(present(profile.displayName)&&name!==profile.displayName)changes.push(issue('profile.displayName','invalid_display_name_used_fallback'));
 if(!present(profile.displayName)&&parts&&name!==parts)changes.push(issue('profile.firstName/profile.lastName','invalid_display_name_used_fallback'));
 if(!present(profile.displayName)&&!parts)changes.push(issue('profile.displayName','email_used_as_display_name'));
 if(name&&FORMULA.test(name))reasons.push('formula_display_name');
 const fields={name};
 for(const [source,target] of Object.entries(profileFields)) {
  if(!present(profile[source]))continue;
  const value=label(profile[source],STANDARD[target].max);
  if(value!==null)fields[target]=value;
  else changes.push(issue('profile.'+source,'value_outside_auth_field_limits'));
 }
 const mappedProfile=new Set(['email','displayName',...Object.keys(profileFields)]);
 if(!present(profile.displayName)){mappedProfile.add('firstName');mappedProfile.add('lastName');}
 if(address===profile.login)mappedProfile.add('login');
 for(const key of Object.keys(profile).sort())if(!mappedProfile.has(key)&&present(profile[key]))changes.push(issue('profile.'+key,'no_native_profile_mapping'));
 const createdAt=isoTime(row.created);
 if(createdAt===null)changes.push(issue('created','auth_import_time_used'));
 for(const key of Object.keys(row).sort()) {
  if(!present(row[key])||['id','profile','status','created','transitioningToStatus'].includes(key)||key==='statusChanged'&&terminatedAt!==null)continue;
  changes.push(issue(key,key==='credentials'?'issuer_bound_credentials':key==='_links'?'provider_links':'no_native_user_mapping'));
 }
 return {email,name,status,state,createdAt,terminatedAt,fields,mailbox:email&&!problem?mailboxOf(email):null,reasons,changes};
}

function groupOf(row) {
 const name=object(row.profile)?label(row.profile.name,80):null;
 const reasons=[];
 if(row.type!=='OKTA_GROUP')reasons.push('okta_managed_group');
 if(!name)reasons.push('invalid_group_name');
 const changes=[issue('type','copied_as_static_group')];
 for(const key of Object.keys(object(row.profile)?row.profile:{}).sort())if(key!=='name'&&present(row.profile[key]))changes.push(issue('profile.'+key,'no_native_group_mapping'));
 for(const key of Object.keys(row).sort())if(!['id','type','profile'].includes(key)&&present(row[key]))changes.push(issue(key,key==='_links'||key==='_embedded'?'provider_links':'no_native_group_mapping'));
 return {name,nameKey:name?asciiFold(name):null,reasons,changes};
}

// Management resource links can identify the source even on a membership or
// assignment row. Never fetch them or interpret app redirects and logo URLs.
function checkSource(row,organization) {
 for(const rel of ['self','user','group','app','users','apps','groups']){
  const href=row?._links?.[rel]?.href;
  if(typeof href!=='string')continue;
  const link=URL.parse(href);
  // Okta's published ListUsers sample spells its inert self link with HTTP.
  // Compare that host at HTTPS; the declared tenant still requires HTTPS.
  if(link?.protocol==='http:')link.protocol='https:';
  if(link?.pathname.startsWith('/api/v1/')&&link.origin!==organization)fail('okta_source_organization_mismatch',409);
 }
}

function parseExportJson(text) {
 let body;
 try {body=JSON.parse(text);}catch {fail('invalid_okta_json');}
 // JSON.parse validates the structure but silently keeps the last repeated key.
 // Scan whole string tokens so braces in custom profile text stay inside strings.
 const objects=[];
 for(const token of text.matchAll(/("(?:\\[\s\S]|[^"\\])*")\s*(:)?|[{}]/g)) {
  if(token[0]==='{')objects.push(new Set());
  else if(token[0]==='}')objects.pop();
  else if(token[2]){
   const keys=objects.at(-1),key=JSON.parse(token[1]);
   if(keys.has(key))fail('invalid_okta_json');
   keys.add(key);
  }
 }
 return body;
}

export function readOktaExport(text,local,organization) {
 const body=parseExportJson(text.replace(/^\uFEFF/,''));
 const responses=Array.isArray(body)?{'/api/v1/users':body}:body;
 if(!object(responses)||!Array.isArray(responses['/api/v1/users']))fail('okta_users_response_required');
 const records=Object.fromEntries(categories.map(key=>[key,[]])),collections=[];
 let total=0;
 for(const [path,rows] of Object.entries(responses)) {
  const members=/^\/api\/v1\/groups\/([\w-]{1,128})\/users$/.exec(path);
  const assignment=/^\/api\/v1\/apps\/([\w-]{1,128})\/(users|groups)$/.exec(path);
  const kind=Object.hasOwn(endpoints,path)?endpoints[path]:members?'memberships':assignment?.[2]==='users'?'appUserAssignments':assignment?'appGroupAssignments':null;
  if(!kind||!Array.isArray(rows))fail('unsupported_okta_response');
  collections.push({path,in:rows.length});
  total+=rows.length;
  if(total>MAX_ROWS)fail('too_many_okta_records',413);
  for(const [index,row] of rows.entries()) {
   checkSource(row,organization);
   const id=object(row)&&typeof row.id==='string'&&idPattern.test(row.id)?row.id:null;
   const reference={path,row:index+1,sourceId:id};
   if(!id){
    const profile=row?.profile,{email,problem}=addressOf(present(profile?.email)?profile.email:profile?.login);
    records[kind].push({reference,mailbox:kind==='users'&&!problem?mailboxOf(email):null,reasons:['invalid_okta_id']});
    continue;
   }
   if(kind==='users')records.users.push({reference,sourceStatus:userStates.has(row.status)?row.status:null,...userOf(row,local)});
   else if(kind==='groups')records.groups.push({reference,...groupOf(row)});
   else if(kind==='memberships')records.memberships.push({reference,group:members[1],reasons:[]});
   else records[kind].push({reference,reasons:[kind==='apps'?'application_requires_new_trust':'assignment_requires_verified_application_mapping']});
  }
 }
 for(const row of records.groups)if(!row.reasons.length&&!Object.hasOwn(responses,'/api/v1/groups/'+row.reference.sourceId+'/users')){
  row.changes.push(issue('memberships','membership_collection_not_supplied'));
 }
 if(!total)fail('empty_okta_export');
 return {collections,records};
}
