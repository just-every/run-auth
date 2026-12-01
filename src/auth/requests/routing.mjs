import {one} from '../core.mjs';
import {SOURCES} from '../workforce/people/fields.mjs';

// Use the directory's source precedence for both submission and live routing.
const managerId=person=>`(SELECT value FROM auth_person_fields WHERE person_id=${person} AND field='manager'
 ORDER BY CASE source ${SOURCES.map((source,index)=>`WHEN '${source}' THEN ${index}`).join(' ')} END LIMIT 1)`;

export function currentManager(ctx,personId) {
 return one(ctx,`SELECT id,version FROM oa_operators WHERE id=${managerId('?')} AND status='active'`,personId);
}

export const nextDeciderSql='CASE WHEN r.manager_id IS NOT NULL AND r.manager_approval_id IS NULL THEN r.manager_id ELSE r.decider_id END';
export const routingColumns=`p.revision AS current_revision,p.decider_id AS current_decider,a.disabled_at,
 m.id AS current_manager,m.version AS current_manager_version,m.status AS current_manager_status`;
export const routingJoins=`LEFT JOIN auth_request_policies p ON p.app_id=r.app_id
 JOIN auth_apps a ON a.id=r.app_id
 LEFT JOIN oa_operators m ON r.manager_id IS NOT NULL AND m.id=${managerId('r.person_id')}`;

export function pendingRoute(row) {
 if(row.policy_revision!==row.current_revision||row.decider_id!==row.current_decider||row.disabled_at!==null)return null;
 if(row.manager_id!==null) {
  if(row.manager_id!==row.current_manager||row.current_manager_status!=='active'||row.manager_id===row.person_id||row.manager_id===row.decider_id)return null;
  if(row.manager_approval_id===null)return {deciderId:row.manager_id,stage:'manager'};
  if(row.manager_approval_version!==row.current_manager_version)return null;
 }
 return {deciderId:row.decider_id,stage:'app'};
}
