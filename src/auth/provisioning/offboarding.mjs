import {all,one} from '../core.mjs';

// Capture assignments before directory rule changes, plus the apps where Auth
// has an account or may have started creating one. The latter can outlive an
// assignment or connector. Use only the current employer's database.
export function stageOffboarding(ctx,id) {
 const groups=`SELECT a.app_id,m.group_id,l.started_at
  FROM auth_offboarding_plans l JOIN auth_group_members m ON m.person_id=l.person_id
  JOIN auth_app_assignments a ON a.principal_type='group' AND a.principal_id=m.group_id
  JOIN auth_scim_connectors c ON c.app_id=a.app_id AND c.push_groups=1 WHERE l.id=?`;
 return [
  ctx.db.prepare(`INSERT INTO auth_offboarding_apps(plan_id,app_id)
   SELECT l.id,a.id FROM auth_offboarding_plans l CROSS JOIN auth_apps a WHERE l.id=? AND (
    EXISTS(SELECT 1 FROM auth_scim_accounts s WHERE s.app_id=a.id AND s.subject_type='person' AND s.subject_id=l.person_id AND s.state!='deleted')
    OR EXISTS(SELECT 1 FROM auth_provisioning q WHERE q.app_id=a.id AND q.subject_type='person' AND q.subject_id=l.person_id AND (q.state IN ('pending','failed','blocked') OR q.claimed_until>l.started_at))
    OR (EXISTS(SELECT 1 FROM auth_scim_connectors c WHERE c.app_id=a.id) AND EXISTS(
     SELECT 1 FROM auth_app_assignments x LEFT JOIN auth_group_members m ON x.principal_type='group' AND m.group_id=x.principal_id
     WHERE x.app_id=a.id AND ((x.principal_type='person' AND x.principal_id=l.person_id) OR m.person_id=l.person_id)))
   )`).bind(id),
  ctx.db.prepare(`UPDATE auth_provisioning AS q SET state='superseded'
   WHERE q.subject_type='person' AND q.state IN ('pending','failed','blocked') AND EXISTS(
    SELECT 1 FROM auth_offboarding_plans l JOIN auth_offboarding_apps a ON a.plan_id=l.id
    WHERE l.id=? AND l.person_id=q.subject_id AND a.app_id=q.app_id)`).bind(id),
  ctx.db.prepare(`INSERT INTO auth_provisioning(id,app_id,subject_type,subject_id,reason,event_at,state,next_attempt_at)
   SELECT lower(hex(randomblob(16))),a.app_id,'person',l.person_id,'person_terminated',l.started_at,'pending',l.started_at
   FROM auth_offboarding_plans l JOIN auth_offboarding_apps a ON a.plan_id=l.id WHERE l.id=?`).bind(id),
  ctx.db.prepare(`UPDATE auth_provisioning SET state='superseded'
   WHERE subject_type='group' AND state IN ('pending','failed','blocked') AND (app_id,subject_id) IN
   (SELECT app_id,group_id FROM (${groups}))`).bind(id),
  ctx.db.prepare(`INSERT INTO auth_provisioning(id,app_id,subject_type,subject_id,reason,event_at,state,next_attempt_at)
   SELECT lower(hex(randomblob(16))),app_id,'group',group_id,'person_terminated',started_at,'pending',started_at
   FROM (${groups})`).bind(id),
 ];
}

const CURRENT=`auth_offboarding_plans l JOIN auth_people d ON d.person_id=l.person_id AND d.terminated_at=l.started_at
 JOIN oa_operators p ON p.id=l.person_id AND p.status='inactive'
 AND l.id=(SELECT latest.id FROM auth_offboarding_plans latest WHERE latest.person_id=l.person_id
  AND latest.started_at=l.started_at ORDER BY latest.rowid DESC LIMIT 1)`;

export function pendingOffboarding(ctx,personId,appId) {
 return one(ctx,`SELECT l.id FROM ${CURRENT} JOIN auth_offboarding_apps a ON a.plan_id=l.id
  WHERE l.person_id=? AND a.app_id=? AND a.verified_at IS NULL`,personId,appId);
}

export function reopenOffboarding(ctx,personId,appId) {
 return ctx.db.prepare(`UPDATE auth_offboarding_apps SET verified_at=NULL,operation=NULL
  WHERE app_id=? AND plan_id IN (SELECT l.id FROM ${CURRENT} WHERE l.person_id=?)`).bind(appId,personId);
}

export function offboardingSubjects(ctx,appId) {
 return all(ctx,`SELECT l.person_id AS id,a.verified_at FROM ${CURRENT} JOIN auth_offboarding_apps a ON a.plan_id=l.id
  WHERE a.app_id=?`,appId);
}

export async function offboardingPlans(ctx) {
 const rows=await all(ctx,`SELECT l.id,l.person_id,l.started_at,a.app_id,p2.name,a.dispatched_at,a.verified_at,a.operation,q.state
  FROM ${CURRENT}
  LEFT JOIN auth_offboarding_apps a ON a.plan_id=l.id
  LEFT JOIN auth_apps p2 ON p2.id=a.app_id
  LEFT JOIN auth_provisioning q ON q.app_id=a.app_id AND q.subject_type='person' AND q.subject_id=l.person_id AND q.state IN ('pending','failed','blocked')
  ORDER BY p2.name,a.app_id`);
 const plans=new Map();
 for(const row of rows) {
  if(!plans.has(row.person_id))plans.set(row.person_id,{localDeniedAt:row.started_at,apps:[]});
  if(row.app_id)plans.get(row.person_id).apps.push({appId:row.app_id,name:row.name,
   status:row.verified_at!==null?'verified':row.state==='pending'?'pending':'needs_attention',
   dispatchedAt:row.dispatched_at,verifiedAt:row.verified_at,operation:row.operation});
 }
 return plans;
}
