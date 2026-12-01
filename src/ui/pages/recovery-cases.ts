import type {AuthPageModel} from '../model.js'
import {escape,csrfField} from '../helpers.js'
import {temporaryPassResult} from './temporary-passes.js'

export function recoveryCasesPanel(model:AuthPageModel):string {
 const cases=model.recoveryCases?.cases??[]
 if(!cases.length)return ''
 const form=(action:string,id:string,label:string,extra='',issue=false)=>`<form class="directory-form" method="post" action="/api/auth${action}" ${issue?'data-temporary-pass-issue':'data-auth-action data-reload="true"'}>${csrfField(model.csrf)}<input type="hidden" name="caseId" value="${escape(id)}">${extra}<button class="secondary-button" type="submit">${label}</button></form>`
 const rows=cases.map(c=>{
  const attest=c.canAttest?form('/recovery/case-attest',c.id,'Attest employee identity'):''
  const issue=c.canReset?form('/temporary-passes/issue',c.id,'Reset and issue temporary pass','<label class="field">Temporary pass reason<input name="reason" required maxlength="500"></label>',true):''
  const reset=c.canReset?form('/roles/reset-factors',c.id,'Reset verified factors',`<input type="hidden" name="personId" value="${escape(c.personId)}"><label class="field">Reset reason<input name="reason" required maxlength="500"></label>`):''
  const cancel=c.canClose&&c.state!=='closed'?form(c.personId===(model.user??model.me)?.id?'/recovery/case-cancel':'/roles/recovery-case',c.id,'Cancel recovery','<input type="hidden" name="caseAction" value="close">'):''
  const revoke=c.canRevokePass?form('/recovery/case-cancel',c.id,'Revoke temporary pass'):''
  const enrollment=c.passRevoked?' · Pass revoked':c.passExpired?' · Pass expired':c.enrollmentIssued?' · Enrollment issued':''
  return `<div class="data-row"><div><strong class="issuer-host">${escape(c.email)}</strong><p class="issuer-host">Case ${escape(c.id)} · ${escape(c.state)}${enrollment}</p></div>${attest}${issue}${reset}${cancel}${revoke}</div>`
 }).join('')
 const enroll=model.page==='account'?`<form class="directory-form" method="post" action="/api/auth/recovery/enroll" data-auth-action data-redirect="/app/methods" data-recovery-enrollment>${csrfField(model.csrf)}<label class="field">Recovery case<input name="caseId" required autocomplete="off"></label><label class="field">Enrollment token<input name="token" type="password" required autocomplete="off"></label><button class="secondary-button" type="submit">Use enrollment link</button></form>`:''
 const canIssue=cases.some(c=>c.canReset)
 const script=canIssue&&!model.temporaryPasses?.people.length?'<script src="/auth-assets/temporary-passes.js" defer></script>':''
 return `<section class="panel" aria-labelledby="recovery-cases-heading" data-temporary-pass-panel><h2 id="recovery-cases-heading">Help-desk recovery cases</h2><p>A current manager attests from their own passkey session. Help desk resets the employee’s factors and issues a temporary pass or emails an enrollment link. Confirm your email before continuing.</p>${rows}${canIssue?temporaryPassResult:''}${enroll}</section>${script}<script src="/auth-assets/recovery-cases.js" defer></script>`
}
