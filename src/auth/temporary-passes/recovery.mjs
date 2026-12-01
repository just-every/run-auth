import {random,hash} from '../core.mjs';
import {HOUR} from '../recovery-cases/index.mjs';

export async function prepareRecoveryPass(ctx,s,review,reason) {
 const requestId=random(),passId=random(),pass=random(),digest=await hash(pass);
 const now=ctx.now(),expiresAt=JSON.parse(review.verification).at+HOUR,personId=review.person_id;
 return {passId,pass,expiresAt,statements:(g,q)=>[
  q(`INSERT INTO auth_temporary_pass_requests(id,person_id,person_version,manager_id,manager_session_id,reason,created_at,expires_at,issued_at)
     SELECT ?,id,version,?,?,?,?,?,? FROM oa_operators WHERE id=? AND ${g.clause}`,requestId,review.verified_by,review.verified_session_id,reason,now,expiresAt,now,personId,...g.args),
  q(`INSERT INTO auth_recovery_case_passes(case_id,request_id) SELECT ?,? WHERE ${g.clause}`,review.id,requestId,...g.args),
  q(`INSERT INTO auth_temporary_passes(id,request_id,person_id,person_version,issuer_id,issuer_session_id,token_hash,created_at,expires_at)
     SELECT ?,?,id,version,?,?,?,?,? FROM oa_operators WHERE id=? AND ${g.clause}`,passId,requestId,s.person_id,s.id,digest,now,expiresAt,personId,...g.args),
 ]};
}
