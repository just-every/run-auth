// A restore or a cancelled invitation leaves this admission marker. An
// ordinary suspension has no marker and must go through the directory.
import {fail} from './core.mjs';
import {requireAccountRank} from './ranks.mjs';
import {requireAuthority} from './local-email.mjs';

export const canReinvite=`oa_operators.status='inactive' AND oa_operators.role!='owner'
 AND EXISTS(SELECT 1 FROM oa_invitation_cancellations c WHERE c.operator_id=oa_operators.id)
 AND NOT EXISTS(SELECT 1 FROM auth_people p WHERE p.person_id=oa_operators.id AND p.terminated_at IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM auth_onboarding h WHERE h.person_id=oa_operators.id
   AND (h.rescinded_at IS NOT NULL OR h.personal_verified_at IS NULL))`;

export async function reinvite(ctx,s,guard,data) {
 if(ctx.organizationId!=='root')fail('invitation_unavailable',409);
 const id=String(data.personId??''),version=Number(data.version);
 if(!id||!Number.isSafeInteger(version)||typeof data.email!=='string')fail('invalid_invitation');
 const account=await requireAccountRank(ctx,s,id,guard);
 // Bind what the owner saw. A change of address, role or state requires
 // another decision. Keep the cancellation until the new proof is accepted.
 const eligible=`id=? AND email=? AND version=? AND ${canReinvite} AND ${account.clause}`;
 const args=[id,data.email,version,...account.args];
 // The invitation trigger also records ordinary People invites, but only
 // on INSERT. Renew its seven-day window together with the status change.
 const [,changed]=await ctx.db.batch([
  ctx.db.prepare(`INSERT INTO auth_org_invitations(person_id,expires_at,cancelled_at,created_by)
   SELECT id,?,NULL,? FROM oa_operators WHERE ${eligible}
   ON CONFLICT(person_id) DO UPDATE SET expires_at=excluded.expires_at,cancelled_at=NULL,created_by=excluded.created_by`)
   .bind(ctx.now()+7*86400000,s.person_id,...args),
  ctx.db.prepare(`UPDATE oa_operators SET status='invited' WHERE ${eligible}
   RETURNING id,email,display_name AS name`).bind(...args),
 ]);
 const person=changed.results[0];
 if(!person){await requireAuthority(ctx,s,guard);fail('invitation_unavailable',409);}
 return person;
}
