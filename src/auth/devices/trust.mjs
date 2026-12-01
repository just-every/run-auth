import {one} from '../core.mjs';

export const DEFAULT_DEVICE_MAX_AGE = 300;

export const devicePolicy = (ctx,appId) =>
 one(ctx,'SELECT max_age_seconds FROM auth_oidc_device_policies WHERE app_id=?',appId);

// Check this in the authorization-code insert as well as at each issuance door.
export function deviceTrustGuard(ctx,s,appId) {
 const now=ctx.now();
 return {clause:`NOT EXISTS(SELECT 1 FROM auth_oidc_device_policies policy WHERE policy.app_id=? AND NOT EXISTS(
  SELECT 1 FROM auth_linux_devices d JOIN auth_sessions a ON a.id=d.session_id AND a.person_id=d.person_id
  JOIN oa_operators p ON p.id=a.person_id
  WHERE d.person_id=? AND d.session_id=? AND d.revoked_at IS NULL
  AND a.revoked_at IS NULL AND a.expires_at>? AND a.person_version=p.version AND p.status='active'
  AND d.checked_at>? - policy.max_age_seconds*1000 AND d.checked_at<=?
 ))`,args:[appId,s.person_id,s.id,now,now,now]};
}

export async function deviceTrusted(ctx,s,appId) {
 const guard=deviceTrustGuard(ctx,s,appId);
 return Boolean((await one(ctx,`SELECT ${guard.clause} AS held`,...guard.args)).held);
}
