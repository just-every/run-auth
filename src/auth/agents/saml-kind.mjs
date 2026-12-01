import {b64,fail,unb64} from '../core.mjs';
import {appSettings} from '../saml/apps.mjs';
import {createSamlApp,samlEntityInUse} from '../workforce/saml-apps.mjs';

const fingerprint=async certificate=>b64(await crypto.subtle.digest('SHA-256',unb64(certificate)));

export const CREATE_SAML_APP='create_saml_app';
export const samlSetupKind={
 ownerOnly:true,
 target(ctx,data,key) {
  if(Object.keys(data).some(field=>!['kind','name','metadata','reason'].includes(field)))fail('invalid_saml_setup_fields');
  if(typeof data.metadata!=='string'||!data.metadata.trim())fail('saml_metadata_required');
  if(data.name!==undefined&&(typeof data.name!=='string'||!data.name.trim()||data.name.trim().length>120))fail('invalid_name');
  const settings=appSettings(ctx,{name:data.name?.trim(),metadata:data.metadata});
  if(settings.entityId!==key.saml_entity_id)fail('preparer_scope_refused',403);
  return {target:settings.entityId,params:{settings}};
 },
 state:async(ctx,target)=>({entityId:target,inUse:await samlEntityInUse(ctx,target)}),
 same:state=>({sql:'NOT EXISTS(SELECT 1 FROM auth_apps WHERE entity_id=?)',args:[state.entityId]}),
 check:state=>state.inUse?'entity_id_in_use':null,
 changes:()=>['The entity ID is now in use in Company Apps'],
 async effect(ctx,state,{settings}) {
  const {signingCertificates,encryptionCertificate,...shown}=settings;
  return {samlSetup:{...shown,inUse:state.inUse,signingFingerprints:await Promise.all(signingCertificates.map(fingerprint)),encryptionFingerprint:encryptionCertificate?await fingerprint(encryptionCertificate):null}};
 },
 run:(ctx,state,claim,{settings},id,actorId)=>[createSamlApp(ctx,settings,{id,actorId,clause:claim.sql,args:claim.args})],
};
