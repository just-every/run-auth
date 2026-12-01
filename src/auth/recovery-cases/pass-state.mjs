import {one} from '../core.mjs';

// A reset still needs resolution when its pass has expired or been revoked.
// A directory change can invalidate the pass while the case still needs resolution.
export const pendingPassRecovery = `SELECT 1 FROM auth_temporary_passes t
 JOIN auth_recovery_case_passes b ON b.request_id=t.request_id
 JOIN auth_role_cases c ON c.id=b.case_id AND c.person_id=t.person_id
 WHERE t.person_id=? AND t.completed_at IS NULL AND c.state='verified'`;

export const hasPendingPassRecovery = (ctx,personId)=>one(ctx,pendingPassRecovery,personId);

export function revokeCasePass(ctx,caseId,g,q) {
 return q(`UPDATE auth_temporary_passes SET revoked_at=COALESCE(revoked_at,?) WHERE request_id=(SELECT request_id FROM auth_recovery_case_passes WHERE case_id=?) AND completed_at IS NULL AND ${g.clause}`,ctx.now(),caseId,...g.args);
}
