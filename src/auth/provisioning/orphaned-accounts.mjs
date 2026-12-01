// Only accounts already bound by Auth are eligible. Require both the verified
// directory identity and an exact ID/externalId match from the app's SCIM API.
import {all,fail,hash,one,run} from '../core.mjs';
import {assignment} from '../workforce/directory.mjs';
import {queue} from './obligations.mjs';
import {connectorOf,ok,PATCH,scim} from './scim.mjs';

const PAGE_SIZE=10;
const FROM=`FROM auth_scim_accounts b
 JOIN auth_apps a ON a.id=b.app_id AND a.disabled_at IS NULL
 JOIN auth_scim_connectors c ON c.app_id=b.app_id
 JOIN oa_operators p ON p.id=b.subject_id
 JOIN auth_emails e ON e.person_id=p.id AND e.proof_kind='work'`;
const BOUND="b.subject_type='person' AND b.state IN ('active','inactive') AND b.remote_id NOT IN ('','.','..')";
const ASSIGNED=`EXISTS(SELECT 1 FROM auth_app_assignments x WHERE x.app_id=b.app_id AND
 ((x.principal_type='person' AND x.principal_id=b.subject_id) OR
  (x.principal_type='group' AND EXISTS(SELECT 1 FROM auth_group_members m WHERE m.group_id=x.principal_id AND m.person_id=b.subject_id))))`;
const SELECT=`SELECT a.id AS appId,a.name AS app,a.version AS appVersion,p.id AS personId,p.email,p.status AS personStatus,p.version AS personVersion,
 e.verified_at AS verifiedAt,b.remote_id AS remoteId,b.state AS boundState,b.updated_at AS boundAt,c.base_url,c.sealed_token,c.created_at,c.rotated_at,
 ${ASSIGNED} AS assigned ${FROM} WHERE ${BOUND}`;

export const accountTarget=(appId,personId)=>JSON.stringify([appId,personId]);
export function accountIds(value) {
 let ids;
 try {if(typeof value==='string'&&value.length<=1024)ids=JSON.parse(value);} catch {}
 return Array.isArray(ids)&&ids.length===2&&ids.every(id=>typeof id==='string'&&id.length>0&&id.length<=256)?ids:null;
}

const revision=c=>c?hash(JSON.stringify([c.base_url,c.sealed_token,c.created_at,c.rotated_at])):null;
const userPath=id=>'/Users/'+encodeURIComponent(id);
async function readAccount(ctx,connector,remoteId,personId) {
 const read=await scim(ctx,connector,'GET',userPath(remoteId)).catch(()=>null);
 if(!read)return 'unverified';
 if(read.status===404)return 'missing';
 if(!ok(read)||!read.body)return 'unverified';
 if(read.body.id!==remoteId||read.body.externalId!==personId)return 'binding changed';
 return read.body.active===true?'active':read.body.active===false?'inactive':'unverified';
}

async function observe(ctx,row) {
 if(!row)return null;
 const {base_url,sealed_token,created_at,rotated_at,...local}=row;
 const connector={app_id:local.appId,base_url,sealed_token,created_at,rotated_at};
 const connection=await revision(connector);
 if(local.assigned)return {state:{...local,connection,remote:'unchecked'},observedAt:null};
 const remote=await readAccount(ctx,connector,local.remoteId,local.personId);
 const observedAt=ctx.now();
 // The read can outlive the assignment, account binding or connector it
 // started with. Only publish remote evidence if that snapshot still holds.
 const guard=localGuard(local,connector);
 const current=await one(ctx,`SELECT 1 WHERE ${guard.sql}`,...guard.args);
 return {state:{...local,connection,remote:current?remote:'unverified'},observedAt};
}

export const orphanedAccount=(ctx,appId,personId)=>one(ctx,`${SELECT} AND b.app_id=? AND b.subject_id=?`,appId,personId).then(row=>observe(ctx,row));

export const accountEvidence=({state,observedAt})=>({
 target:accountTarget(state.appId,state.personId),
 appId:state.appId,app:state.app,personId:state.personId,email:state.email,personStatus:state.personStatus,
 remoteId:state.remoteId,remote:state.remote,assigned:Boolean(state.assigned),verifiedAt:state.verifiedAt,observedAt,
});

export async function orphanedAccounts(ctx,cursor) {
 const after=cursor===null?null:accountIds(cursor)||fail('invalid_scim_account_cursor');
 const rows=await all(ctx,`${SELECT} AND NOT ${ASSIGNED}${after?' AND (b.app_id,b.subject_id)>(?,?)':''}
  ORDER BY b.app_id,b.subject_id LIMIT ?`,...(after??[]),PAGE_SIZE+1);
 const observations=await Promise.all(rows.slice(0,PAGE_SIZE).map(row=>observe(ctx,row)));
 const last=rows[PAGE_SIZE-1];
 return {
  orphanedAccounts:observations.filter(({state})=>state.remote==='active').map(accountEvidence),
  unverified:observations.filter(({state})=>state.remote==='unverified'||state.remote==='binding changed').length,
  nextCursor:rows.length>PAGE_SIZE?accountTarget(last.appId,last.personId):null,
 };
}

// Keep the local side of the observation consistent when publishing evidence,
// filing the proposal, claiming approval and dispatching the network write.
function localGuard(state,connector) {
 return {
  sql:`EXISTS(SELECT 1 ${FROM} WHERE ${BOUND} AND b.app_id=? AND b.subject_id=? AND b.remote_id=? AND b.state=? AND b.updated_at=?
   AND a.version=? AND p.version=? AND p.email=? AND p.status=? AND e.verified_at=? AND c.base_url=? AND c.sealed_token=?
   AND c.created_at=? AND c.rotated_at IS ? AND NOT ${ASSIGNED})`,
  args:[state.appId,state.personId,state.remoteId,state.boundState,state.boundAt,state.appVersion,state.personVersion,state.email,state.personStatus,state.verifiedAt,connector.base_url,connector.sealed_token,connector.created_at,connector.rotated_at],
  connector,
 };
}

export async function orphanGuard(ctx,state) {
 const connector=await connectorOf(ctx,state.appId);
 if(await revision(connector)!==state.connection)return {sql:'0',args:[],connector:null};
 return localGuard(state,connector);
}

export async function deactivateOrphan(ctx,state,guard,authority,expiresAt) {
 const allowed=await one(ctx,`SELECT 1 WHERE ?<? AND ${guard.sql} AND ${authority.clause}`,ctx.now(),expiresAt,...guard.args,...authority.args);
 if(!allowed)return {reason:'scim_deactivation_target_changed'};

 const path=userPath(state.remoteId);
 // Even a lost PATCH response can be resolved by an independent read-back.
 await scim(ctx,guard.connector,'PATCH',path,{schemas:[PATCH],Operations:[{op:'replace',path:'active',value:false}]});
 const remote=await readAccount(ctx,guard.connector,state.remoteId,state.personId);
 const verifiedAt=ctx.now();
 if(remote==='inactive') {
  const saved=await run(ctx,`UPDATE auth_scim_accounts SET state='inactive',updated_at=? WHERE app_id=? AND subject_type='person' AND subject_id=? AND ${guard.sql}`,verifiedAt,state.appId,state.personId,...guard.args);
  if(saved.meta.changes)return {reason:'scim_deactivation_verified',verifiedAt};
 }
 // An assignment can arrive while a SCIM call is in flight. Ensure the
 // current assignment is provisioned even if its initial write raced ours.
 if(await assignment(ctx,state.appId,state.personId)) {
  await queue(ctx,state.appId,[['person',state.personId]],'orphan_review_assignment_restored');
  return {reason:'scim_deactivation_target_changed'};
 }
 return {reason:'scim_deactivation_unverified'};
}
