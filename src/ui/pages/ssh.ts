import type { AuthPageModel, SshModel } from '../model.js'
import { emptyState, escape } from '../helpers.js'

function issuance(model: SshModel): string {
  if (!model.assigned.length) return emptyState('No SSH server groups are assigned to you.')
  if (!model.caReady) return emptyState('Certificate issuance is paused until an administrator sets up the SSH certificate authority.')
  const targets = model.assigned.map(target => `<option value="${escape(target.id)}">${escape(target.name)}</option>`).join('')
  return `<section class="panel stacked" aria-labelledby="ssh-certificate-heading">
    <h2 id="ssh-certificate-heading">Get a certificate</h2>
    <form class="stacked" method="post" action="/api/auth/ssh/options" data-auth-action data-ssh-options>
      <div class="field"><label for="ssh-target">Server group</label><select id="ssh-target" name="targetId" required>${targets}</select></div>
      <label class="field">Ed25519 public key<textarea name="publicKey" rows="2" maxlength="1024" spellcheck="false" required></textarea></label>
      <div class="button-row"><button class="primary-button" type="submit">Prepare key verification</button></div>
    </form>
    <form class="stacked" method="post" action="/api/auth/ssh/issue" data-auth-action data-ssh-issue hidden>
      <input type="hidden" name="transaction">
      <p>Run this command within five minutes. Adjust the private key path to match the public key you submitted.</p>
      <label class="field">Verification command<textarea rows="3" data-ssh-command readonly spellcheck="false"></textarea></label>
      <label class="field">SSH signature<textarea name="signature" rows="5" maxlength="1024" spellcheck="false" required></textarea></label>
      <div class="button-row"><button class="primary-button" type="submit">Issue SSH certificate</button></div>
    </form>
    <div class="stacked" data-ssh-result hidden>
      <div class="button-row"><a class="primary-button" data-ssh-download download="id_ed25519-cert.pub">Download certificate</a></div>
      <p>Connect with <code>ssh -i ~/.ssh/id_ed25519 -o CertificateFile=./id_ed25519-cert.pub username@server</code> using the account and host your administrator configured.</p>
    </div>
  </section>`
}

function management(model: SshModel, confirmed: boolean): string {
  const groups = model.groups?.map(group => `<option value="${escape(group.id)}">${escape(group.name)}</option>`).join('')
  const restoreCA = model.managed?.length && !model.caReady
    ? `<p>Create a new certificate authority and update its trusted public key on the servers for these groups.</p>
      ${confirmed ? '<form method="post" action="/api/auth/ssh/setup-ca" data-auth-action data-reload="true"><button class="secondary-button" type="submit">Set up certificate authority</button></form>' : ''}`
    : '<p>Auth creates this organization’s SSH certificate authority when you add the first server group.</p>'
  const rows = model.managed?.map(target => `<div class="stacked">
    <h3>${escape(target.name)}</h3><p>Auth group ${escape(target.groupName)}</p>
    <details><summary>Linux account principals</summary>${target.people.length ? target.people.map(person => `<label class="field">${escape(person.email)}<input value="${escape(person.principal)}" readonly></label>`).join('') : '<p>This group has no active members.</p>'}</details>
    ${confirmed ? `<form method="post" action="/api/auth/ssh/remove" data-auth-action data-reload="true" data-confirm="Remove this server group? Previously issued certificates can still be used until they expire."><input type="hidden" name="targetId" value="${escape(target.id)}"><button class="danger-button" type="submit">Remove server group</button></form>` : ''}
  </div>`).join('')
  return `<section class="panel stacked" aria-labelledby="ssh-admin-heading">
    <h2 id="ssh-admin-heading">Manage server groups</h2>
    ${model.caPublicKey ? `<label class="field">SSH certificate authority public key<textarea rows="2" readonly>${escape(model.caPublicKey)}</textarea></label><p>Set <code>TrustedUserCAKeys</code> to the file containing this key. Set <code>AuthorizedPrincipalsFile</code> to a root-owned path such as <code>/etc/ssh/auth-principals/%u</code>. Add each engineer’s listed principal to the file for their own Linux account on the appropriate servers.</p>` : restoreCA}
    ${rows ?? ''}
    ${!confirmed ? '<p><a href="/app/methods#email-confirmation">Confirm your email</a> to change server groups.</p>' : groups ? `<form class="stacked" method="post" action="/api/auth/ssh/create" data-auth-action data-reload="true"><label class="field">Server group name<input name="name" maxlength="80" required></label><div class="field"><label for="ssh-auth-group">Auth group</label><select id="ssh-auth-group" name="groupId" required>${groups}</select></div><div class="button-row"><button class="secondary-button" type="submit">Add server group</button></div></form>` : '<p><a href="/app/people">Create an Auth group</a> to assign it to a server group.</p>'}
  </section>`
}

export function renderSshPage(model: AuthPageModel): string {
  const ssh = model.ssh
  if (!ssh?.canIssue) {
    const action = model.methods?.length
      ? '<button class="primary-button" type="button" data-passkey-authenticate data-return-to="/app/ssh">Sign in with a passkey</button>'
      : '<a class="primary-button" href="/app/methods">Register a passkey</a>'
    return `<section class="panel stacked"><p>SSH access requires an eligible Auth account and a passkey sign-in.</p><div class="button-row">${action}</div></section>`
  }
  return issuance(ssh) + (ssh.canManage ? management(ssh, model.localEmailConfirmed === true) : '')
}
