import {all,auditDetail,one,run} from '../core.mjs';
import {deliverGenericLogouts} from '../oidc-apps/session.mjs';
import {liveFamily} from './authority.mjs';

const queueRefreshLogouts=(prepare,now,condition,...args)=>prepare(`INSERT INTO auth_oidc_logouts(id,client_id,person_id,sid,jti,next_attempt_at,created_at)
 SELECT 'refresh:'||f.id,f.client_id,f.person_id,f.id,'refresh:'||f.id,?,? FROM auth_refresh_families f
 JOIN auth_oidc_clients c ON c.client_id=f.client_id
 WHERE c.backchannel_logout_uri IS NOT NULL AND f.logout_queued_at IS NULL AND ${condition}
 ON CONFLICT(id) DO NOTHING RETURNING id`,now,now,...args);

export function revokePersonRefreshGrants(prepare,guard,personId,now,reason) {
 return [
  queueRefreshLogouts(prepare,now,`f.person_id=? AND f.revoked_at IS NULL AND ${guard.clause}`,personId,...guard.args),
  prepare(`UPDATE auth_refresh_families SET revoked_at=?,reason=?,logout_queued_at=? WHERE person_id=? AND revoked_at IS NULL AND ${guard.clause}`,now,reason,now,personId,...guard.args),
 ];
}

export async function endFamily(ctx,id,reason,actor=null) {
 const changed=await one(ctx,'UPDATE auth_refresh_families SET revoked_at=?,reason=? WHERE id=? AND revoked_at IS NULL RETURNING *',ctx.now(),reason,id);
 if(changed)await auditDetail(ctx,actor??changed.person_id,'refresh_family_ended',id,{clientId:changed.client_id,reason});
 const family=changed??await one(ctx,'SELECT * FROM auth_refresh_families WHERE id=?',id);
 if(!family||family.logout_queued_at!==null)return;
 // The queue and marker commit together, so a crash cannot lose a supported
 // logout or create duplicate queues. The existing delivery worker retries it.
 const [queued]=await ctx.db.batch([
  queueRefreshLogouts((sql,...args)=>ctx.db.prepare(sql).bind(...args),ctx.now(),'f.id=?',id),
  ctx.db.prepare('UPDATE auth_refresh_families SET logout_queued_at=? WHERE id=? AND logout_queued_at IS NULL').bind(ctx.now(),id),
 ]);
 if(queued.meta.changes){const work=deliverGenericLogouts(ctx,['refresh:'+id]);if(ctx.waitUntil)ctx.waitUntil(work);else await work;}
}
export async function maintainFamilies(ctx,{personId=null,appId=null,reason='authority_ended'}={}) {
 const rows=await all(ctx,`SELECT f.* FROM auth_refresh_families f JOIN auth_oidc_clients c ON c.client_id=f.client_id WHERE f.revoked_at IS NULL${personId?' AND f.person_id=?':''}${appId?' AND c.app_id=?':''}`,...(personId?[personId]:[]),...(appId?[appId]:[]));
 for(const f of rows)if(personId||appId||!await liveFamily(ctx,f))await endFamily(ctx,f.id,reason);
}
