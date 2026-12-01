import type {AuthPageModel} from '../model.js'
import {dateText,escape} from '../helpers.js'

const characters = {lowercase:'Lowercase letter',uppercase:'Uppercase letter',digit:'Digit',symbol:'Symbol'} as const
type Character = keyof typeof characters
interface PasswordRule {
 minLength: number
 required: Character[]
 lockoutAttempts: number
 lockoutMinutes: number | null
}
type GroupRule = PasswordRule & {groupId: string}
interface Group {id: string; name: string}
interface Person {id: string; name: string; email: string; groupId: string | null}

export interface PasswordPoliciesModel {
 config: {revision: string; enabled: boolean; defaultPolicy: PasswordRule; groupPolicies: GroupRule[]}
 groups: Group[]
 people: Person[]
}
export interface PasswordModel {
 policy: PasswordRule
 configured: boolean
 locked: boolean
 lockedUntil: number | null
}

const limits = (rule: PasswordRule) => `<div class="field"><label>Minimum length<input name="minLength" type="number" min="8" max="64" value="${rule.minLength}" required></label></div>
 <div class="button-row">${Object.entries(characters).map(([value,label])=>`<label><input type="checkbox" name="required" value="${value}"${rule.required.includes(value as Character)?' checked':''}> ${label} required</label>`).join('')}</div>
 <div class="field"><label>Failed attempts before lockout<input name="lockoutAttempts" type="number" min="1" max="100" value="${rule.lockoutAttempts}" required></label></div>
 <div class="field"><label>Lockout duration in minutes<input name="lockoutMinutes" type="number" min="1" max="10080" value="${rule.lockoutMinutes??''}"></label><span class="data-meta">Leave blank to require a password change to unlock.</span></div>`

const groupRule = (rule: GroupRule,groups: Group[],index: number) => `<fieldset class="stacked" data-password-group>
 <legend data-password-priority>Priority ${index+1}</legend>
 <div class="field"><label for="password-group-${index}">Group</label><select id="password-group-${index}" name="groupId" required><option value="">Choose a group</option>${groups.map(group=>`<option value="${escape(group.id)}"${group.id===rule.groupId?' selected':''}>${escape(group.name)}</option>`).join('')}</select></div>
 ${limits(rule)}
 <div class="button-row"><button class="secondary-button" type="button" data-password-move="-1">Move up</button><button class="secondary-button" type="button" data-password-move="1">Move down</button><button class="secondary-button" type="button" data-password-remove>Remove group policy</button></div></fieldset>`

export function passwordPoliciesPanel(model: AuthPageModel): string {
 const policies=model.factors?.passwordPolicies
 if(!policies)return ''
 const {config,groups,people}=policies
 const labeled=(person: Person)=>{
  const index=config.groupPolicies.findIndex(rule=>rule.groupId===person.groupId)
  return index<0?'Default policy':`${groups.find(group=>group.id===person.groupId)?.name??''} (priority ${index+1})`
 }
 const rows=people.map(person=>`<div class="data-row"><strong>${escape(person.name)}</strong><span>${escape(person.email)}</span><span>${escape(labeled(person))}</span></div>`).join('')
 return `<section class="panel stacked" aria-labelledby="password-policies-heading">
 <div class="panel-header"><div><h2 id="password-policies-heading">Password policies</h2><p>Enable web password sign-in for employees. The first matching group policy applies. Employees outside those groups use the default.</p></div></div>
 <form class="stacked" method="post" action="/api/auth/factors/password/publish" data-password-policies>
 <input type="hidden" name="revision" value="${escape(config.revision)}">
 <label><input type="checkbox" name="enabled"${config.enabled?' checked':''}> Enable employee password sign-in</label>
 <fieldset class="stacked" data-password-default><legend>Default policy</legend>${limits(config.defaultPolicy)}</fieldset>
 <div class="stacked" data-password-groups>${config.groupPolicies.map((rule,index)=>groupRule(rule,groups,index)).join('')}</div>
 <template data-password-group-template>${groupRule({...config.defaultPolicy,groupId:''},groups,0)}</template>
 <div class="button-row"><button class="secondary-button" type="button" data-password-add${groups.length?'':' disabled'}>Add group policy</button><button class="secondary-button" type="button" data-password-preview>Preview affected employees</button><button class="primary-button" type="submit" disabled>Publish password policies</button></div>
 <p role="status" data-password-status>Publishing requires a passkey and email confirmation within the last ten minutes.</p>
 <details data-password-preview-details><summary>Published policy assignments</summary><div class="data-list" data-password-people>${rows||'<p>No eligible employees.</p>'}</div></details>
 </form></section>`
}

export function passwordPanel(model: AuthPageModel): string {
 const state=model.factors?.password
 if(!state)return ''
 const {configured,locked,lockedUntil,policy}=state
 const strong=(model.user?.amr??[]).includes('hwk')
 const required=policy.required.map(value=>characters[value].toLowerCase()).join(', ')
 const duration=policy.lockoutMinutes===null?'until you change your password':`for ${policy.lockoutMinutes} minutes`
 return `<section class="panel stacked" aria-labelledby="password-heading"><div class="panel-header"><div><h2 id="password-heading">Password</h2>
 <p>Use at least ${policy.minLength} characters${required?` and include each of the following: ${escape(required)}`:''}. After ${policy.lockoutAttempts} failed attempts, password sign-in is locked ${duration}.</p></div></div>
 ${locked?`<p>Password sign-in is locked until ${lockedUntil===null?'you change your password':escape(dateText(lockedUntil))}. You can still sign in with a passkey.</p>`:''}
 ${strong?`<form method="post" class="stacked" action="/api/auth/factors/password/set" data-auth-action data-reload="true"><div class="field"><label for="new-password">New password</label><input id="new-password" name="password" type="password" autocomplete="new-password" maxlength="1024" required></div><button class="secondary-button" type="submit">${configured?'Change password':'Set password'}</button></form>`:'<p>Sign in with a passkey and confirm your email to set or change your password.</p>'}
 </section>`
}
