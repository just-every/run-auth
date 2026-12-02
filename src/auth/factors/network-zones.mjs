import {auditDetail,fail,hash,json,one,random,requireSession} from '../core.mjs';
import {authority,requireAuthority,requireLocalEmail} from '../local-email.mjs';
import {address,matchedIpRange,normalizeIpRanges} from '../network-address.mjs';

export const NETWORK_ZONE_PATH='/api/auth/company-apps/network-zone';

export function clientNetworkAddress(ctx,request) {
 // Capture ingress evidence before internal redirects or tenant routing clone
 // the Request. Cloudflare Worker subrequests do not attest the browser's IP.
 return !ctx.local&&request.cf&&!request.headers.has('cf-worker')?address(request.headers.get('cf-connecting-ip')):null;
}

export function networkZoneOf(row) {
 return {ranges:row?.ranges?JSON.parse(row.ranges):[],revision:row?.revision??null};
}
const revisionSql='(SELECT revision FROM auth_network_zones WHERE app_id=?)';
export function networkZoneGuard(appId,revision) {
 return {clause:`${revisionSql} IS ?`,args:[appId,revision]};
}
export async function networkZoneCurrent(ctx,appId,revision) {
 const guard=networkZoneGuard(appId,revision);
 return Boolean((await one(ctx,`SELECT ${guard.clause} AS current`,...guard.args)).current);
}

export async function recordZoneIssuance(ctx,s,appId,event,revision,writeSession,policyGuard,additionalWrites) {
 const zone=networkZoneGuard(appId,revision);
 const guard=policyGuard?{clause:`(${zone.clause}) AND (${policyGuard.clause})`,args:[...zone.args,...policyGuard.args]}:zone;
 const audit=ctx.db.prepare(`INSERT INTO auth_activity(actor_id,event,subject_id,created_at)
  SELECT ?,?,?,? WHERE ${guard.clause}`).bind(s.person_id,event,appId,ctx.now(),...guard.args);
 const result=writeSession?(await ctx.db.batch([audit,writeSession(guard),...(additionalWrites?.(guard)??[])]))[0]:await audit.run();
 return Boolean(result.meta.changes);
}

function evaluate(ranges,ip) {
 if(!ranges.length)return {allowed:true,rule:'No network restriction'};
 if(!ip)return {allowed:false,rule:'Default deny',reason:'Client address unverified'};
 const match=matchedIpRange(ranges,ip);
 return match?{allowed:true,rule:match}:{allowed:false,rule:'Default deny',reason:'Outside the allowed networks'};
}

export async function checkNetworkZone(ctx,s,appId,door) {
 const zone=networkZoneOf(await one(ctx,'SELECT ranges,revision FROM auth_network_zones WHERE app_id=?',appId));
 const decision=evaluate(zone.ranges,ctx.clientNetworkAddress);
 if(zone.ranges.length)await auditDetail(ctx,s.person_id,'app_network_zone_decision',appId,{
  door,result:decision.allowed?'Allowed':'Denied',matched_rule:decision.rule,
  reason:decision.reason,address_evidence:ctx.clientNetworkAddress?'Verified at ingress':'Unavailable',policy_revision:zone.revision,
 });
 return {...decision,revision:zone.revision};
}

export async function networkZoneAction(ctx,request,data,publish) {
 const s=await requireSession(ctx,request,true);
 if(publish)requireLocalEmail(ctx,s);
 const appId=String(data?.appId??'');
 const ranges=normalizeIpRanges(typeof data?.ranges==='string'?data.ranges.split(/\s+/).filter(Boolean):data?.ranges);
 if(!ranges)fail('invalid_network_zone_ranges');
 const app=await one(ctx,`SELECT a.name,a.version,a.protocol,z.ranges,z.revision FROM auth_apps a
  LEFT JOIN auth_network_zones z ON z.app_id=a.id WHERE a.id=? AND a.disabled_at IS NULL`,appId);
 if(!app)fail('app_not_found',404);
 const current=networkZoneOf(app);
 const digest=await hash(JSON.stringify([appId,app.version,current.revision,ranges]));
 const changed=JSON.stringify(current.ranges)!==JSON.stringify(ranges);
 if(!publish) {
  const sample=typeof data.sampleIp==='string'?data.sampleIp.trim():'';
  const ip=sample?address(sample):ctx.clientNetworkAddress;
  if(sample&&!ip)fail('invalid_network_zone_sample');
  return json({digest,ranges,changed,current:evaluate(current.ranges,ip),proposed:evaluate(ranges,ip),
   addressEvidence:sample?'Sample address':ip?'Your verified address':'No verified address',
   invalidatesOidcCodes:changed&&app.protocol==='oidc'});
 }
 if(data.digest!==digest)fail('network_zone_preview_changed',409);
 if(!changed)return json({ok:true,changed:false});

 const guard=authority(ctx,s,['owner','admin']),previous=networkZoneGuard(appId,current.revision),revision=random();
 const q=(sql,...args)=>ctx.db.prepare(sql).bind(...args);
 const published=networkZoneGuard(appId,revision);
 const detail=JSON.stringify({app:app.name,allowed_ranges:ranges,policy_revision:revision,result:ranges.length?'Published':'Removed network restriction'});
 const [saved]=await ctx.db.batch([
  q(`INSERT INTO auth_network_zones(app_id,ranges,revision) SELECT ?,?,? WHERE ${guard.clause}
   AND EXISTS(SELECT 1 FROM auth_apps WHERE id=? AND version=? AND disabled_at IS NULL) AND ${previous.clause}
   ON CONFLICT(app_id) DO UPDATE SET ranges=excluded.ranges,revision=excluded.revision`,
   appId,JSON.stringify(ranges),revision,...guard.args,appId,app.version,...previous.args),
  // A relying party redeems from its own network. The authorization code proves the
  // browser passed the rule at issuance, so publishing retires older codes.
  q(`DELETE FROM auth_oidc_codes WHERE client_id=(SELECT client_id FROM auth_oidc_clients WHERE app_id=?) AND ${published.clause}`,appId,...published.args),
  q(`INSERT INTO auth_activity(actor_id,event,subject_id,created_at)
   SELECT ?,'app_network_zone_published',?,? WHERE ${published.clause}`,s.person_id,appId,ctx.now(),...published.args),
  q('INSERT INTO auth_activity_details(activity_id,detail) SELECT last_insert_rowid(),? WHERE changes()=1',detail),
 ]);
 if(!saved.meta.changes){await requireAuthority(ctx,s,guard);fail('network_zone_preview_changed',409);}
 return json({ok:true,changed:true});
}
