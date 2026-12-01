import {one,fail} from '../core.mjs';
import {currentManager} from './routing.mjs';

export async function submissionTarget(ctx,s,{targetId,operation,reason,role,durationMs}) {
 if(operation!=='request')fail('invalid_request_decision');
 const policy=await one(ctx,`SELECT p.*,a.disabled_at,EXISTS(SELECT 1 FROM auth_request_manager_policies m WHERE m.app_id=p.app_id) AS require_manager
  FROM auth_request_policies p JOIN auth_apps a ON a.id=p.app_id WHERE p.app_id=?`,targetId)??fail('request_policy_required',403);
 if(policy.disabled_at!==null)fail('app_unavailable',403);
 if(policy.decider_id===s.person_id)fail('self_approval_refused',403);
 const manager=policy.require_manager?await currentManager(ctx,s.person_id)??fail('request_manager_required',409):null;
 if(manager?.id===s.person_id)fail('self_approval_refused',403);
 if(manager?.id===policy.decider_id)fail('independent_app_approver_required',409);
 const duration=Number(durationMs),requestedRole=role==null||role===''?null:String(role).trim();
 if(requestedRole?.length>80)fail('invalid_request_role');
 if(!Number.isSafeInteger(duration)||duration<60000||duration>policy.max_duration_ms)fail('invalid_request_duration');
 if(await one(ctx,"SELECT 1 FROM auth_access_requests WHERE app_id=? AND person_id=? AND (state='pending' OR (state='approved' AND (expires_at IS NULL OR expires_at>?)))",targetId,s.person_id,ctx.now()))fail('request_state_changed',409);
 const person=await one(ctx,"SELECT id,version FROM oa_operators WHERE id=? AND status='active'",s.person_id)??fail('requester_unavailable',403);
 return {snapshot:{policy,person,manager,purpose:reason,role:requestedRole,durationMs:duration},role:requestedRole,durationMs:duration,personId:s.person_id};
}
export function submissionStatements(ctx,s,target,id,won,p) {
 const {policy,manager,role,purpose,durationMs}=target.snapshot;
 const statements=[p(`INSERT INTO auth_access_requests(id,app_id,person_id,role,purpose,duration_ms,decider_id,policy_revision,created_at)
  SELECT ?,?,?,?,?,?,?,?,? WHERE ${won.clause}`,id,policy.app_id,s.person_id,role,purpose,durationMs,policy.decider_id,policy.revision,ctx.now(),...won.args)];
 if(manager)statements.push(p(`INSERT INTO auth_request_manager_steps(request_id,manager_id,manager_source,manager_set_at)
  SELECT ?,?,?,? WHERE ${won.clause}`,id,manager.id,manager.source,manager.set_at,...won.args));
 return statements;
}
