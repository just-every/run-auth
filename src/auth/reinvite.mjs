// A restore or a cancelled invitation leaves this admission marker. An
// ordinary suspension has no marker and must go through the directory.
import {fail,one} from './core.mjs';
import {requireAccountRank} from './ranks.mjs';
import {requireAuthority} from './local-email.mjs';

export const canReinvite=`oa_operators.status='inactive' AND oa_operators.role!='owner'
 AND EXISTS(SELECT 1 FROM oa_invitation_cancellations c WHERE c.operator_id=oa_operators.id)
 AND NOT EXISTS(SELECT 1 FROM auth_people p WHERE p.person_id=oa_operators.id AND p.terminated_at IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM auth_onboarding h WHERE h.person_id=oa_operators.id
   AND (h.rescinded_at IS NOT NULL OR h.personal_verified_at IS NULL))
 AND NOT EXISTS(SELECT 1 FROM auth_org_invitations i WHERE i.person_id=oa_operators.id)`;

export async function reinvite(ctx,s,guard,data) {
 const id=String(data.personId??''),version=Number(data.version);
 if(!id||!Number.isSafeInteger(version)||typeof data.email!=='string')fail('invalid_invitation');
 const account=await requireAccountRank(ctx,s,id,guard);
 // Bind what the owner saw. A change of address, role or state requires
 // another decision. Keep the cancellation until the new proof is accepted.
 const person=await one(ctx,`UPDATE oa_operators SET status='invited'
  WHERE id=? AND email=? AND version=? AND ${canReinvite} AND ${account.clause}
  RETURNING id,email,display_name AS name`,id,data.email,version,...account.args);
 if(!person){await requireAuthority(ctx,s,guard);fail('invitation_unavailable',409);}
 return person;
}
