import {fail} from '../core.mjs';
import {accountEvidence,accountIds,accountTarget,deactivateOrphan,orphanedAccount,orphanGuard} from '../provisioning/orphaned-accounts.mjs';

const EVIDENCE_LIFETIME=10*60*1000;
const liveBinding=(state,_params,ctx)=>orphanGuard(ctx,state.facts);

export const ORPHAN_KIND={
 target(ctx,data) {
  const ids=accountIds(data.target)||fail('invalid_scim_account_target');
  return {target:accountTarget(...ids),params:{}};
 },
 async state(ctx,target) {
  const ids=accountIds(target),observation=ids&&await orphanedAccount(ctx,...ids);
  // A read time is evidence, while the state digest covers the facts read.
  return {facts:observation?.state??null,observedAt:observation?.observedAt??null};
 },
 digestState({facts}) {
  if(!facts)return null;
  // Local provisioning bookkeeping is checked at dispatch. The digest retains
  // the same reviewed facts for proposals filed before that extra guard.
  const {boundState,...reviewed}=facts;
  return reviewed;
 },
 filingGuard:liveBinding,
 same:liveBinding,
 check:({facts})=>!facts?'scim_account_not_bound':facts.assigned?'scim_assignment_present':facts.remote!=='active'?'scim_account_not_verified_active':null,
 effect:(ctx,{facts,observedAt})=>({orphanedAccount:facts?accountEvidence({state:facts,observedAt}):null}),
 expiresAt:(now,state)=>state.observedAt+EVIDENCE_LIFETIME,
 changes:(before,after)=>{
  if(!after.facts)return ['The verified directory or SCIM account binding is unavailable'];
  if(after.facts.assigned)return ['A direct or group app assignment is now present'];
  if(before.facts.remote!==after.facts.remote)return [`SCIM account state: ${before.facts.remote} → ${after.facts.remote}`];
  return ['The directory identity, app, connector or account binding changed'];
 },
 run:()=>[],
 complete:(ctx,state,guard,authority,expiresAt)=>deactivateOrphan(ctx,state.facts,guard,authority,expiresAt),
};
