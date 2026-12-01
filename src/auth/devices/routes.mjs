import {all,AuthError,b64,challenge,consumeChallenge,fail,hash,json,one,requireSession,run,unb64,utf8} from '../core.mjs';
import {authority,requireAuthority,requireLocalEmail} from '../local-email.mjs';
import {appAccessGuard,requireAppAccess} from '../onboarding/gate.mjs';
import {lowerAccountRank,requireAccountRank} from '../ranks.mjs';
import {roleState} from '../roles/state.mjs';
import {DEFAULT_DEVICE_MAX_AGE} from './trust.mjs';

export const DEVICES='/api/auth/devices';
const ROLES=['owner','admin'],PAIR_AGE=5*60000,PASSKEY_AGE=10*60000;
const idValue=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);
const blob=(value,length)=>typeof value==='string'&&value.length===length&&/^[A-Za-z0-9_-]+$/.test(value);
const issuer=ctx=>ctx.issuer??ctx.origin;

export async function devicesModel(ctx,s) {
 const admin=ROLES.includes(s.role)&&JSON.parse(s.amr).includes('hwk');
 const devices=await all(ctx,`SELECT d.id,d.person_id,d.label,d.paired_at,d.checked_at,d.revoked_at,p.email,
  d.person_id=? AS own, (d.session_id IS NOT NULL AND d.session_id=?) AS current_session,
  CASE WHEN d.person_id=? AND d.session_id=? THEN d.pairing_id END AS pairing_id
  FROM auth_linux_devices d JOIN oa_operators p ON p.id=d.person_id
  WHERE d.person_id=? OR ?=1 ORDER BY d.paired_at DESC,d.id`,s.person_id,s.id,s.person_id,s.id,s.person_id,admin?1:0);
 const roles=admin&&devices.some(device=>!device.own&&!device.revoked_at)?await roleState(ctx,s):null;
 return {issuer:issuer(ctx),devices:devices.map(({person_id,...device})=>({
  ...device,can_revoke:Boolean(roles&&!device.revoked_at&&lowerAccountRank(roles,person_id)),
 }))};
}

export async function devicesRead(ctx,request) {
 return json(await devicesModel(ctx,await requireSession(ctx,request)));
}

// P-256 public points and signatures use the fixed-width Web Crypto formats.
// The purpose and full issuer (including the organization path) are signed.
async function validSignature(publicKey,signature,message) {
 if(!blob(publicKey,87)||!blob(signature,86))return false;
 try {
  const key=await crypto.subtle.importKey('raw',unb64(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,unb64(signature),utf8.encode(JSON.stringify(message)));
 }catch{return false;}
}

async function pairingAuthority(ctx,s) {
 if(!JSON.parse(s.amr).includes('hwk'))fail('device_passkey_required',403);
 requireLocalEmail(ctx,s);
 await requireAppAccess(ctx,s);
 const email=authority(ctx,s),app=appAccessGuard(ctx,s),now=ctx.now();
 const passkey='EXISTS(SELECT 1 FROM auth_passkey_session_proofs pk WHERE pk.session_id=? AND pk.person_id=? AND pk.verified_at>? AND pk.verified_at<=?)';
 const proofArgs=[s.id,s.person_id,now-PASSKEY_AGE,now];
 if(!await one(ctx,`SELECT 1 WHERE ${passkey}`,...proofArgs))fail('device_passkey_required',403);
 return {clause:`${email.clause} AND ${app.clause} AND ${passkey}`,args:[...email.args,...app.args,...proofArgs]};
}

async function startPairing(ctx,s) {
 const guard=await pairingAuthority(ctx,s);
 const pairing=await challenge(ctx,'linux_device_pair',s.person_id,await hash(s.id),{},PAIR_AGE,guard);
 if(!pairing)fail('session_authority_changed',403);
 return json({issuer:issuer(ctx),pairing});
}

async function finishPairing(ctx,s,data) {
 const label=typeof data.label==='string'?data.label.trim():'',response=typeof data.response==='string'?data.response.trim():'';
 if(!label||label.length>80||/[\x00-\x1f\x7f]/.test(label)||!idValue(data.pairing)||!blob(response,172))fail('invalid_device_pairing');
 const [publicKey,signature]=decodePairing(response);
 if(!await validSignature(publicKey,signature,['run-auth-linux-pair-v1',issuer(ctx),data.pairing]))fail('invalid_device_pairing');
 await pairingAuthority(ctx,s);
 try {await consumeChallenge(ctx,data.pairing,'linux_device_pair',await hash(s.id));}
 catch(error){if(error instanceof AuthError)fail('device_pairing_expired',409);throw error;}
 const id=await hash(publicKey),pairingId=await hash(data.pairing),guard=await pairingAuthority(ctx,s),now=ctx.now();
 const [paired]=await ctx.db.batch([
  ctx.db.prepare(`INSERT INTO auth_linux_devices(id,person_id,public_key,label,session_id,pairing_id,paired_at)
   SELECT ?,?,?,?,?,?,? WHERE ${guard.clause}
   ON CONFLICT(id) DO UPDATE SET label=excluded.label,session_id=excluded.session_id,pairing_id=excluded.pairing_id,
    paired_at=excluded.paired_at,last_issued_at=NULL,checked_at=NULL
   WHERE auth_linux_devices.person_id=excluded.person_id AND auth_linux_devices.revoked_at IS NULL`)
   .bind(id,s.person_id,publicKey,label,s.id,pairingId,now,...guard.args),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,'linux_device_paired',?,? WHERE changes()=1")
   .bind(s.person_id,id,now),
 ]);
 if(!paired.meta.changes){await requireAuthority(ctx,s,guard);fail('device_unavailable',409);}
 return json({ok:true},201);
}

function decodePairing(value) {
 // The response concatenates a 65-byte public point and a 64-byte signature.
 const bytes=unb64(value);
 return [b64(bytes.slice(0,65)),b64(bytes.slice(65))];
}

async function checkIn(ctx,data) {
 const {id,pairingId,issuedAt,signature}=data;
 if(!idValue(id)||!idValue(pairingId)||!Number.isSafeInteger(issuedAt)||!blob(signature,86))fail('invalid_device_check_in');
 const device=await one(ctx,'SELECT * FROM auth_linux_devices WHERE id=? AND pairing_id=? AND revoked_at IS NULL',id,pairingId);
 if(!device||!await validSignature(device.public_key,signature,['run-auth-linux-check-in-v1',issuer(ctx),id,pairingId,issuedAt]))fail('device_check_in_refused',403);
 const now=ctx.now();
 if(issuedAt<=now-30000||issuedAt>now+5000)fail('device_check_in_refused',403);
 const updated=await run(ctx,`UPDATE auth_linux_devices SET checked_at=?,last_issued_at=?
  WHERE id=? AND pairing_id=? AND revoked_at IS NULL AND (last_issued_at IS NULL OR last_issued_at<?)
  AND EXISTS(SELECT 1 FROM auth_sessions a JOIN oa_operators p ON p.id=a.person_id
   WHERE a.id=auth_linux_devices.session_id AND a.person_id=auth_linux_devices.person_id
   AND a.revoked_at IS NULL AND a.expires_at>? AND a.person_version=p.version AND p.status='active')`,
  Math.min(now,issuedAt),issuedAt,id,pairingId,issuedAt,now);
 if(!updated.meta.changes)fail('device_check_in_refused',403);
 return json({ok:true});
}

async function revoke(ctx,s,data,admin) {
 if(!idValue(data.id))fail('device_not_found',404);
 if(!JSON.parse(s.amr).includes('hwk'))fail('device_passkey_required',403);
 requireLocalEmail(ctx,s);
 const device=await one(ctx,`SELECT person_id FROM auth_linux_devices
  WHERE id=? AND revoked_at IS NULL AND (?=1 OR person_id=?)`,data.id,admin?1:0,s.person_id);
 if(!device)fail('device_not_found',404);
 const local=authority(ctx,s,admin?ROLES:null);
 const guard=admin?await requireAccountRank(ctx,s,device.person_id,local):local;
 const now=ctx.now(),event=admin?'linux_device_revoked':'linux_device_removed';
 const [revoked]=await ctx.db.batch([
  ctx.db.prepare(`UPDATE auth_linux_devices SET revoked_at=?,session_id=NULL,pairing_id=NULL WHERE id=?
   AND revoked_at IS NULL AND person_id=? AND ${guard.clause}`)
   .bind(now,data.id,device.person_id,...guard.args),
  ctx.db.prepare('INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,?,?,? WHERE changes()=1')
   .bind(s.person_id,event,data.id,now),
 ]);
 if(!revoked.meta.changes){await requireAuthority(ctx,s,guard);fail('device_not_found',404);}
 return json({ok:true});
}

async function configure(ctx,s,data) {
 const enabled=data.enabled===true||data.enabled==='true';
 if(![true,false,'true','false'].includes(data.enabled))fail('invalid_device_policy');
 const age=Number(data.maxAgeSeconds??DEFAULT_DEVICE_MAX_AGE),id=String(data.appId??'');
 if(enabled&&(!Number.isSafeInteger(age)||age<5||age>900))fail('invalid_device_policy');
 requireLocalEmail(ctx,s);
 const guard=authority(ctx,s,ROLES),now=ctx.now();
 const [changed]=await ctx.db.batch([
  ctx.db.prepare(`UPDATE auth_apps SET version=version+1,updated_at=? WHERE id=? AND protocol='oidc'
   AND disabled_at IS NULL AND EXISTS(SELECT 1 FROM auth_oidc_clients WHERE app_id=?)
   AND COALESCE((SELECT max_age_seconds FROM auth_oidc_device_policies WHERE app_id=?),0)<>? AND ${guard.clause}`)
   .bind(now,id,id,id,enabled?age:0,...guard.args),
  ctx.db.prepare("INSERT INTO auth_activity(actor_id,event,subject_id,created_at) SELECT ?,'oidc_device_policy_changed',?,? WHERE changes()=1")
   .bind(s.person_id,id,now),
  enabled?ctx.db.prepare(`INSERT INTO auth_oidc_device_policies(app_id,max_age_seconds) SELECT ?,? WHERE changes()=1
   ON CONFLICT(app_id) DO UPDATE SET max_age_seconds=excluded.max_age_seconds`).bind(id,age)
   :ctx.db.prepare('DELETE FROM auth_oidc_device_policies WHERE app_id=? AND changes()=1').bind(id),
 ]);
 if(!changed.meta.changes) {
  await requireAuthority(ctx,s,guard);
  if(!await one(ctx,'SELECT 1 FROM auth_oidc_clients c JOIN auth_apps a ON a.id=c.app_id WHERE a.id=? AND a.disabled_at IS NULL',id))fail('app_not_found',404);
 }
 return json({ok:true});
}

export async function deviceAction(ctx,request,path,data) {
 if(!data||typeof data!=='object'||Array.isArray(data))fail('invalid_json');
 if(path==='/check-in')return checkIn(ctx,data);
 const admin=path==='/revoke'||path==='/policy';
 const s=await requireSession(ctx,request,admin);
 if(path==='/pair/start')return startPairing(ctx,s);
 if(path==='/pair/finish')return finishPairing(ctx,s,data);
 if(path==='/remove'||path==='/revoke')return revoke(ctx,s,data,admin);
 if(path==='/policy')return configure(ctx,s,data);
 fail('not_found',404);
}
