import {one} from '../core.mjs';
import {SOURCES} from '../workforce/people/fields.mjs';

// Use the directory's source precedence for both submission and live routing.
const managerField=person=>`(SELECT rowid FROM auth_person_fields WHERE person_id=${person} AND field='manager'
 ORDER BY CASE source ${SOURCES.map((source,index)=>`WHEN '${source}' THEN ${index}`).join(' ')} END LIMIT 1)`;

export function currentManager(ctx,personId) {
 return one(ctx,`SELECT m.id,m.version,f.source,f.set_at FROM auth_person_fields f JOIN oa_operators m ON m.id=f.value
  WHERE f.rowid=${managerField('?')} AND m.status='active'`,personId);
}

export const managerStepJoin='LEFT JOIN auth_request_manager_steps step ON step.request_id=r.id';
export const nextDeciderSql='CASE WHEN step.manager_id IS NOT NULL AND step.approval_id IS NULL THEN step.manager_id ELSE r.decider_id END';
export const routingColumns=`p.revision AS current_revision,p.decider_id AS current_decider,a.disabled_at,
 step.manager_id,step.manager_source,step.manager_set_at,step.approval_id AS manager_approval_id,step.approved_version AS manager_approval_version,
 (mp.app_id IS NOT NULL) AS current_requires_manager,
 m.id AS current_manager,m.version AS current_manager_version,m.status AS current_manager_status,
 f.source AS current_manager_source,f.set_at AS current_manager_set_at`;
export const routingJoins=`LEFT JOIN auth_request_policies p ON p.app_id=r.app_id
 LEFT JOIN auth_request_manager_policies mp ON mp.app_id=p.app_id
 JOIN auth_apps a ON a.id=r.app_id
 ${managerStepJoin}
 LEFT JOIN auth_person_fields f ON step.manager_id IS NOT NULL AND f.rowid=${managerField('r.person_id')}
 LEFT JOIN oa_operators m ON m.id=f.value`;

export function pendingRoute(row) {
 if(row.policy_revision!==row.current_revision||row.decider_id!==row.current_decider||row.disabled_at!==null)return null;
 if(Boolean(row.current_requires_manager)!==(row.manager_id!==null))return null;
 if(row.manager_id!==null) {
  if(row.manager_id!==row.current_manager||row.current_manager_status!=='active'||row.manager_id===row.person_id||row.manager_id===row.decider_id)return null;
  if(row.manager_source!==row.current_manager_source||row.manager_set_at!==row.current_manager_set_at)return null;
  if(row.manager_approval_id===null)return {deciderId:row.manager_id,stage:'manager'};
  if(row.manager_approval_version!==row.current_manager_version)return null;
 }
 return {deciderId:row.decider_id,stage:'app'};
}
