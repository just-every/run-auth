import {one} from '../core.mjs';

// Issuance resets the employee's factors. Closing the case or losing the local
// pass cannot undo that reset. Only a case-authorized replacement clears it.
export const pendingPassRecovery = 'SELECT 1 FROM auth_pass_recovery_requirements WHERE person_id=?';

export const hasPendingPassRecovery = (ctx,personId)=>one(ctx,pendingPassRecovery,personId);

export const hasBoundRecoveryLink = (ctx,s)=>one(ctx,`SELECT 1 FROM auth_recovery_enrollments e
 JOIN auth_role_cases c ON c.id=e.case_id WHERE e.person_id=? AND e.person_version=? AND e.enrollment_session_id=?
 AND e.consumed_at IS NOT NULL AND e.cancelled_at IS NULL AND e.completed_at IS NULL AND e.expires_at>? AND c.state='verified'`,
 s.person_id,s.person_version,s.id,ctx.now());

export function revokeCasePass(ctx,caseId,g,q) {
 return q(`UPDATE auth_temporary_passes SET revoked_at=COALESCE(revoked_at,?) WHERE request_id=(SELECT request_id FROM auth_recovery_case_passes WHERE case_id=?) AND completed_at IS NULL AND ${g.clause}`,ctx.now(),caseId,...g.args);
}

export function finishPassRecovery(ctx,s,newSessionId) {
 const completed=`EXISTS(SELECT 1 FROM auth_sessions WHERE id=?) AND (EXISTS(
  SELECT 1 FROM auth_temporary_passes t JOIN auth_recovery_case_passes b ON b.request_id=t.request_id
  WHERE t.person_id=? AND t.enrollment_session_id=? AND t.completed_at IS NOT NULL
 ) OR EXISTS(
  SELECT 1 FROM auth_recovery_enrollments WHERE person_id=? AND enrollment_session_id=? AND completed_at IS NOT NULL
 ))`;
 const args=[newSessionId,s.person_id,s.id,s.person_id,s.id];
 return [
  ctx.db.prepare(`UPDATE auth_sessions SET revoked_at=? WHERE person_id=? AND id<>? AND revoked_at IS NULL
   AND EXISTS(${pendingPassRecovery}) AND ${completed}`).bind(ctx.now(),s.person_id,newSessionId,s.person_id,...args),
  ctx.db.prepare(`DELETE FROM auth_pass_recovery_requirements WHERE person_id=? AND ${completed}`).bind(s.person_id,...args),
 ];
}
