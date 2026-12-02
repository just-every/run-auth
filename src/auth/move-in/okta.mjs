import {admittedSubjectsQuery} from './subjects.mjs';
import {matches} from '../workforce/people/groups.mjs';
import {STANDARD} from '../workforce/people/fields.mjs';
import {all,fail,hash,json,one,random,requireSession,utf8} from '../core.mjs';
import {epoch} from '../admin-api/concurrency.mjs';
import {authority,requireAuthority,requireLocalEmail} from '../local-email.mjs';
import {mailboxOf,MAX_FILE_BYTES} from './parse.mjs';
import {readOktaExport} from './okta-export.mjs';

export const OKTA_WORKFORCE_FORMAT='okta-workforce';
const event='okta_workforce_imported';
const roles=['owner','admin'];
const asciiFold=value=>value.replace(/[A-Z]/g,ch=>ch.toLowerCase());
const increment=(counts,key)=>counts.set(key,(counts.get(key)??0)+1);

async function upload(ctx,request) {
 if(request.headers.get('origin')!==ctx.origin)fail('origin_required',403);
 if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')??''))fail('unsupported_content_type',415);
 const maximum=6*MAX_FILE_BYTES+4096;
 if(Number(request.headers.get('content-length')??0)>maximum)fail('file_too_large',413);
 const reader=request.body?.getReader();
 if(!reader)fail('invalid_json');
 const decoder=new TextDecoder('utf-8',{fatal:true});
 let text='',size=0,data;
 try {
  for(;;){
   const {done,value}=await reader.read();
   if(done)break;
   size+=value.length;
   if(size>maximum)fail('file_too_large',413);
   text+=decoder.decode(value,{stream:true});
  }
  data=JSON.parse(text+decoder.decode());
 }catch(error){if(error.status)throw error;fail('invalid_json');}
 finally{void reader.cancel().catch(()=>{});reader.releaseLock();}
 if(typeof data?.text!=='string')fail('okta_export_required');
 if(utf8.encode(data.text).length>MAX_FILE_BYTES)fail('file_too_large',413);
 if(typeof data.fileName!=='string'||!data.fileName||data.fileName.length>200||/[\/\\\x00-\x1f\x7f]/.test(data.fileName))fail('invalid_file_name');
 const date=typeof data.exportDate==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(data.exportDate)?new Date(data.exportDate):null;
 if(!date||!Number.isFinite(+date)||date.toISOString().slice(0,10)!==data.exportDate)fail('export_date_required');
 let origin;try{origin=new URL(data.organization);}catch{fail('invalid_okta_organization');}
 if(origin.protocol!=='https:'||origin.origin!==data.organization||origin.origin.length>250)fail('invalid_okta_organization');
 if(data.digest!==undefined&&(typeof data.digest!=='string'||!/^[-_\w]{43}$/.test(data.digest)))fail('invalid_okta_preview_digest');
 return data;
}

const sourceKey=(organization,sourceId)=>'okta:'+organization+':'+sourceId;
async function planImport(ctx,organization,records) {
 const [existingPeople,bindings,existingGroups,hook,admissions]=await Promise.all([
  all(ctx,'SELECT email FROM oa_operators'),
  all(ctx,"SELECT source_id FROM auth_person_sources WHERE source='directory' AND substr(source_id,1,?)=?",sourceKey(organization,'').length,sourceKey(organization,'')),
  all(ctx,'SELECT id,name,rule FROM auth_groups'),
  one(ctx,"SELECT 1 FROM auth_hooks WHERE point='user_import' AND disabled_at IS NULL LIMIT 1"),
  all(ctx,admittedSubjectsQuery,'okta'),
 ]);
 const existingMailboxes=new Set(existingPeople.map(p=>mailboxOf(p.email.trim().toLowerCase())));
 const boundUsers=new Set(bindings.map(p=>p.source_id));
 const legacySubjects=new Set(admissions.map(r=>r.source_id));
 const rules=existingGroups.filter(g=>g.rule).map(g=>JSON.parse(g.rule));
 const boundGroups=new Set(existingGroups.map(g=>g.id));
 const groupNames=new Set(existingGroups.map(g=>asciiFold(g.name)));
 const users=new Map(),groups=new Map(),userIds=new Map(),groupIds=new Map(),mailboxes=new Map(),names=new Map(),edges=new Set();
 for(const row of records.users){
  if(row.reference.sourceId)increment(userIds,row.reference.sourceId);
  if(row.mailbox){const ids=mailboxes.get(row.mailbox)??new Set();ids.add(row.reference.sourceId);mailboxes.set(row.mailbox,ids);}
 }
 for(const row of records.groups)if(row.reference.sourceId){
  increment(groupIds,row.reference.sourceId);
  if(row.nameKey&&row.reasons.length===0)increment(names,row.nameKey);
 }
 for(const row of records.users){
  const id=row.reference.sourceId;
  if(!id)continue;
  row.sourceKey=sourceKey(organization,id);
  if(userIds.get(id)>1)row.reasons.push('duplicate_user_id');
  if(mailboxes.get(row.mailbox)?.size>1)row.reasons.push('duplicate_mailbox');
  if(row.sourceKey.length>128)row.reasons.push('source_binding_too_long');
  if(boundUsers.has(row.sourceKey)||legacySubjects.has(id))row.reasons.push('okta_user_already_imported');
  else if(existingMailboxes.has(row.mailbox))row.reasons.push('existing_auth_mailbox');
  if(row.status==='active'&&rules.some(rule=>matches(rule,{kind:STANDARD.kind.default,...row.fields})))row.reasons.push('destination_group_rule_requires_review');
  if(hook)row.reasons.push('user_import_hook_requires_reviewed_invitation');
  if(!row.reasons.length)users.set(id,row);
 }
 for(const row of records.groups){
  const id=row.reference.sourceId;
  if(!id)continue;
  row.groupId=await hash(sourceKey(organization,'group:'+id));
  if(groupIds.get(id)>1)row.reasons.push('duplicate_group_id');
  if(names.get(row.nameKey)>1)row.reasons.push('duplicate_group_name');
  if(boundGroups.has(row.groupId))row.reasons.push('okta_group_already_imported');
  else if(groupNames.has(row.nameKey))row.reasons.push('existing_auth_group_name');
  if(!row.reasons.length)groups.set(id,row);
 }
 for(const row of records.memberships){
  const id=row.reference.sourceId;
  if(!id)continue;
  const edge=row.group+':'+id;
  if(edges.has(edge))row.reasons.push('duplicate_membership');
  edges.add(edge);
  if(!groups.has(row.group))row.reasons.push('group_not_carried');
  if(!users.has(id))row.reasons.push('user_not_carried');
  else if(users.get(id).status!=='active')row.reasons.push('user_inactive');
 }
 return {users,groups};
}

function tally(records,native=false) {
 return Object.fromEntries(Object.entries(records).map(([kind,rows])=>{
  const result=rows.map(row=>({
   ...row.reference,
   ...(row.sourceStatus?{sourceStatus:row.sourceStatus}:{}),
   ...(row.reasons.length?{reasons:row.reasons}:{...(row.state?{state:row.state}:{}),...(row.changes?.length?{changes:row.changes}:{}),...(native?{authId:row.personId??row.groupId,...(row.memberId?{personId:row.memberId}:{})}:{})}),
  }));
  const skipped=result.filter(row=>row.reasons).length;
  return [kind,{in:rows.length,carried:rows.length-skipped,reportedNotCarried:skipped,rows:result}];
 }));
}

export async function oktaWorkforceReceipt(ctx,batchId) {
 const row=await one(ctx,'SELECT snapshot FROM auth_import_okta WHERE batch_id=?',batchId);
 return row?JSON.parse(row.snapshot):null;
}

function prepareReceipt(records,plan,collections,digest,organization) {
 const id=random(),people=[...plan.users.values()],groups=[...plan.groups.values()];
 for(const row of people)row.personId=random();
 const members=records.memberships.filter(row=>!row.reasons.length);
 for(const row of members){
  row.groupId=plan.groups.get(row.group).groupId;
  row.memberId=plan.users.get(row.reference.sourceId).personId;
 }
 const receipt={batchId:id,digest,organization,collections,entities:tally(records,true)};
 const serialized=JSON.stringify(receipt);
 if(utf8.encode(serialized).length>MAX_FILE_BYTES)fail('okta_receipt_too_large',413);
 return {receipt,serialized,id,people,groups,members};
}

async function apply(ctx,s,data,fileHash,version,{receipt,serialized,id,people,groups,members}) {
 const now=ctx.now();
 const fields=people.flatMap(row=>Object.entries(row.fields).map(([field,value])=>({personId:row.personId,field,value})));
 const guard=authority(ctx,s,roles);
 const hookGuard=people.length?"AND NOT EXISTS(SELECT 1 FROM auth_hooks WHERE point='user_import' AND disabled_at IS NULL)":'';
 const statements=[ctx.db.prepare(`INSERT INTO auth_import_batches(id,source_system,format,file_name,file_hash,export_date,row_count,created_by,created_at)
  SELECT ?,'okta',?,?,?,?,?,?,? WHERE ${guard.clause} AND EXISTS(SELECT 1 FROM auth_admin_api_epoch WHERE id=1 AND version=?) ${hookGuard}
  AND NOT EXISTS(SELECT 1 FROM auth_okta_import_commits WHERE file_hash=?) ON CONFLICT DO NOTHING`).bind(id,OKTA_WORKFORCE_FORMAT,data.fileName,fileHash,data.exportDate,receipt.entities.users.in,s.person_id,now,...guard.args,version,fileHash)];
 // D1 commits this batch atomically. The inserted batch is the write guard
 // for its own rows, even after their triggers advance the directory epoch.
 const inserted='EXISTS(SELECT 1 FROM auth_import_batches WHERE id=?)';
 const insertRows=(table,columns,values,rows,...bindings)=>{
  for(let start=0;start<rows.length;start+=150)statements.push(ctx.db.prepare(
   `INSERT INTO ${table}(${columns}) SELECT ${values} FROM json_each(?) WHERE ${inserted}`,
  ).bind(...bindings,JSON.stringify(rows.slice(start,start+150)),id));
 };
 insertRows('oa_operators','id,email,display_name,role,status,version,created_at',
  "value->>'personId',value->>'email',value->>'name','member',value->>'status',1,coalesce(value->>'createdAt',?)",people,now);
 insertRows('auth_person_sources','person_id,source,source_id,bound_by,bound_at',
  "value->>'personId','directory',value->>'sourceKey',?,?",people,s.person_id,now);
 insertRows('auth_person_fields','person_id,field,source,value,set_by,set_at',
  "value->>'personId',value->>'field','directory',value->>'value',?,?",fields,s.person_id,now);
 insertRows('auth_people','person_id,terminated_at',"value->>'personId',value->>'terminatedAt'",people.filter(row=>row.terminatedAt!==null));
 insertRows('auth_groups','id,name,created_by,created_at',"value->>'groupId',value->>'name',?,?",groups,s.person_id,now);
 insertRows('auth_group_members','group_id,person_id,added_by,added_at',"value->>'groupId',value->>'memberId',?,?",members,s.person_id,now);
 statements.push(
  ctx.db.prepare(`INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,?,?,? WHERE ${inserted}`).bind(s.person_id,event,id,now,id),
  ctx.db.prepare(`INSERT INTO auth_import_okta(batch_id,snapshot) SELECT ?,? WHERE ${inserted}`).bind(id,serialized,id),
  ctx.db.prepare(`INSERT INTO auth_okta_import_commits(file_hash,batch_id,carried_users) SELECT ?,?,? WHERE ${inserted}`).bind(fileHash,id,people.length,id),
 );
 const [committed]=await ctx.db.batch(statements);
 return committed.meta.changes?receipt:null;
}

export async function oktaWorkforceImport(ctx,request) {
 const s=await requireSession(ctx,request,true);requireLocalEmail(ctx,s);
 const data=await upload(ctx,request),fileHash=await hash(JSON.stringify([OKTA_WORKFORCE_FORMAT,data.organization,data.text]));
 const replay=async()=>{
  const batch=await one(ctx,'SELECT batch_id AS id FROM auth_okta_import_commits WHERE file_hash=?',fileHash);
  if(!batch)return null;
  const receipt=await oktaWorkforceReceipt(ctx,batch.id);
  if(!receipt)return json({error:'okta_import_receipt_unavailable',status:'applied',replayed:true,batchId:batch.id},410);
  return json({status:'applied',replayed:true,...receipt});
 };
 const previous=await replay();
 if(previous)return previous;
 const {collections,records}=readOktaExport(data.text,ctx.local,data.organization);
 const version=await epoch(ctx),plan=await planImport(ctx,data.organization,records);
 const entities=tally(records),digest=await hash(JSON.stringify([fileHash,data.fileName,data.exportDate,version,s.id,entities]));
 if(data.digest!==undefined&&data.digest!==digest){
  const raced=await replay();
  if(raced)return raced;
  fail('okta_import_preview_stale',409);
 }
 const prepared=prepareReceipt(records,plan,collections,digest,data.organization);
 if(data.digest===undefined)return json({status:'preview',digest,collections,entities});
 const receipt=await apply(ctx,s,data,fileHash,version,prepared);
 if(receipt)return json({status:'applied',replayed:false,...receipt},201);
 await requireAuthority(ctx,s,authority(ctx,s,roles));
 const raced=await replay();
 if(raced)return raced;
 fail('okta_import_preview_stale',409);
}
