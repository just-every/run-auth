(() => {
  const organizationPrefix = window.location.pathname.match(/^\/org\/[a-f0-9]{32}(?=\/|$)/)?.[0] || ''
  const organizationPath = path => {
    const url = new URL(path, window.location.origin)
    if (url.origin !== window.location.origin || !organizationPrefix || url.pathname.startsWith('/org/')) return path
    return organizationPrefix + url.pathname + url.search + url.hash
  }
  const root = document.documentElement
  const signInCopy = JSON.parse(document.querySelector('[data-signin-copy]')?.dataset.signinCopy || 'null')
  const showStatus = (message, kind = 'info', scope) => {
    const statuses = scope ? scope.querySelectorAll('[data-localized-status]') : document.querySelectorAll('[data-auth-status]')
    for (const status of statuses) {
      status.textContent = message
      status.dataset.kind = kind
      status.hidden = false
      status.setAttribute('role', kind === 'error' ? 'alert' : 'status')
    }
  }
  const passRefused = 'That pass was refused. It may be wrong, already used or expired. Ask your administrator or manager for a new one.'
  const friendlyErrors = {
    country_passkey_context_changed: 'Your sign-in country or account changed, or the request expired. Open the app again to restart sign-in.',
    invalid_ssh_public_key: 'Paste the single line from your Ed25519 .pub file.',
    invalid_ssh_key_proof: 'The signature did not match. Prepare a new verification command and run it with the private key that matches your public key.',
    ssh_access_denied: 'Your account has no access to this server group.',
    ssh_ca_exists: 'The certificate authority is already set up. Reload to get its public key.',
    ssh_ca_unavailable: 'An administrator needs to set up the SSH certificate authority.',
    ssh_passkey_required: 'Sign in with your passkey before requesting a certificate.',
    ssh_rate_limited: 'Too many SSH requests. Try again in a minute.',
    ssh_target_exists: 'Choose a different server group name.',
    invalid_swa_url: 'Enter the app’s exact HTTPS sign-in URL. Local Auth also allows HTTP loopback addresses.',
    invalid_swa_selectors: 'Enter distinct CSS selectors for the username and password inputs.',
    invalid_swa_credential: 'Enter both the app username and password.',
    swa_url_in_use: 'A password-only app already uses that sign-in URL.',
    launcher_access_unavailable: 'You no longer have access to that app. Reload Your apps.',
    password_signin_refused: 'Password sign-in was refused. Check your details or use a passkey or email link. After repeated attempts, wait 15 minutes.',
    password_not_enabled: 'Web password sign-in is unavailable for this account.',
    invalid_password_length: 'Enter a password of at least 12 characters and no more than 256.',
    password_confirmation_mismatch: 'The two passwords do not match.',
    password_sign_in_refused: 'Could not sign in with that password. Use your passkey, or reset or unlock your password.',
    password_recovery_unavailable: 'Password recovery is unavailable for this sign-in. Ask your employer’s Auth administrator for help.',
    password_not_set: 'Set a password with your passkey first.',
    invalid_new_password: 'Use at least 12 characters for your new password.',
    password_unchanged: 'Choose a password different from your current one.',
    temporary_pass_unavailable: passRefused,
    temporary_pass_target_refused: passRefused,
    temporary_pass_target_changed: passRefused,
    temporary_pass_authority_changed: passRefused,
    temporary_pass_person_mismatch: 'That pass belongs to a different account. Sign out, then enter it again.',
    temporary_pass_rate_limited: 'Too many attempts. Wait an hour, or ask your administrator or manager for a new pass.',
    domain_not_verified: 'Prove ownership of this exact domain on Sign-in methods first.',
    domain_already_claimed: 'Another employer holds this domain. Contact your installation owner.',
    domain_challenge_incorrect: 'The TXT record does not match yet. Check its exact name and value, then try again.',
    domain_challenge_expired_or_used: 'This ownership challenge expired or was already used. Start a new challenge.',
    domain_dns_unavailable: 'DNS could not be read. Retry when your DNS service is available.',
    domain_claim_changed: 'Ownership changed during verification. Reload and review the current claim.',
    mandatory_notification_required: 'Recovery, factor reset or removal, and administrator role notices cannot be turned off.',
    notification_explicit_consent_required: 'Confirm the notification recipients and report response before saving.',
    notification_security_owner_required: 'Choose an active security owner.',
    notification_slack_not_configured: 'Configure a security Slack destination before enabling escalation.',

    diagnostic_consent_required: 'Approve sending this precise redacted snapshot before requesting a diagnosis.',
    diagnostic_model_not_configured: 'The owner must configure the diagnosis model before preparing a repair.',
    diagnostic_model_unavailable: 'The diagnosis model is unavailable. Configuration has not changed.',
    diagnostic_model_invalid: 'The model returned an unsupported diagnosis. Inspect the approved facts and prepare again.',
    assigned_test_identity_required: 'Choose an active employee assigned to this company app.',
    callback_query_not_supported: 'Choose a callback without a query string for this scoped repair.',
    replacement_certificate_unavailable: 'The published replacement certificate is no longer valid. Prepare a new diagnosis.',
    untrusted_diagnostic_fields: 'Raw traces, credentials and additional instructions are not accepted by diagnostics.',
    invalid_followup_timezone: 'Choose a valid timezone, such as America/New_York or Australia/Brisbane.',
    invalid_followup_calendar: 'Choose business days, a local reminder time and valid holiday dates.',
    invalid_followup_policy: 'Choose reminder and deadline intervals from 1 to 90 business days.',
    invalid_followup_schedule: 'Choose a deadline at least as far away as the next reminder.',
    followup_explicit_consent_required: 'Confirm the reminder policy and approved recipients before saving.',
    followup_approved_recipient_required: 'Choose an employee, holding help desk or active administrator to receive reminders.',
    followup_escalation_recipient_required: 'Choose an active administrator to receive repeated escalation.',
    followup_recipient_requires_admin: 'Reminder recipients must be active owners or administrators.',
    followup_owner_requires_admin: 'Choose an active owner or administrator for this follow-up.',
    followup_changed: 'This follow-up changed during your request. Reload and review its current state.',
    followup_holder_required: 'Only the person currently holding this follow-up can send its reminder early.',
    followup_policy_disabled: 'An authorized person must enable the reminder policy before a reminder can be sent.',
    followup_unavailable: 'This follow-up is no longer open. Reload to see its result.', 
    hook_timeout: 'An inline sign-in hook timed out. Try signing in again.',
    hook_refused: 'Your employer’s sign-in hook refused this request.',
    hook_invalid_response: 'The hook tried to change a protected or unapproved field.',
    invalid_hook_url: 'Use an HTTPS endpoint that resolves only to public addresses.',
    invalid_hook_scope: 'Choose an OpenID Connect app for token hooks or a SAML app for assertion hooks. Registration and import hooks use no app.',
    invalid_hook_fields: 'Choose custom claim or attribute names; identity, roles and MFA fields are protected.',
    account_unavailable: 'This account cannot sign in right now.',
    required_provider: 'Sign in with the provider required by your email domain first.',
    unknown_provider: 'Choose a provider configured for this Auth install.',
    upstream_proof_expired: 'Sign in with your provider again, then continue.',
    email_proof_required: 'Confirm your email in this browser first.',
    invalid_password: 'Enter a password of up to 1,024 characters.',
    weak_password: 'Choose a password that meets the length and character requirements shown above.',
    invalid_password_sign_in: 'Password sign-in failed. Check your details or continue with a passkey.',
    password_unavailable: 'Password sign-in is unavailable for this account.',
    password_state_changed: 'Your password or policy changed during this request. Reload Sign-in methods and try again.',
    invalid_password_policy: 'Check the length, character and lockout settings for each policy.',
    invalid_password_group: 'Choose a different existing group for each group policy.',
    password_policy_changed: 'Published policies or groups changed. Reload Sign-in methods and review the current policies.',
    password_preview_required: 'Preview the current draft and employee assignments before publishing.',
    local_email_step_up_required: 'Open Sign-in methods, choose Confirm my email, and complete the email link in this browser. Then retry within ten minutes.',
    invalid_signin_branding: 'Enter an employer name up to 100 characters and a welcome message up to 500 characters.',
    signin_branding_changed: 'Sign-in branding changed. Reload to review the current version.',
    signin_branding_no_preview: 'Preview your changes before publishing.',
    signin_branding_no_rollback: 'There is no earlier sign-in branding to restore.',
    enrollment_session_changed: 'This passkey request belongs to another sign-in. Start the registration again.',
    device_passkey_required: 'Confirm with your passkey in Sign-in methods, then try again within ten minutes.',
    invalid_device_pairing: 'Enter a name and paste the pairing response from the Linux connector.',
    device_pairing_expired: 'Start Linux enrollment again in this sign-in and run the new pairing command.',
    device_unavailable: 'This connector key is already assigned to another person or its trust was revoked. Ask your administrator for help.',
    device_not_found: 'This device is unavailable or its trust has already ended.',
    invalid_device_policy: 'Choose a maximum check-in age from 5 to 900 seconds.',
    passkey_session_expired: 'Your passkey session has ended. Sign in with your passkey, then request a new email confirmation.',
    session_authority_changed: 'Your sign-in changed during this request. Sign in again, then request a new email confirmation.',
    invalid_domain: 'Enter a valid domain name.',
    invalid_email: 'Enter a valid email address.',
    person_already_exists: 'This person already exists. Review their People entry. If suspended, prepare a Restore person proposal on Agents before inviting again.',
    no_passkeys: 'Register a passkey before requesting recovery.',
    passkey_admin_required: 'Sign in with a passkey to use administrator actions.',
    step_up_session_required: 'Sign in from your company desktop again, then continue with a passkey.',
    step_up_passkey_unavailable: 'This app requires a registered passkey. Open Sign-in methods to set one up.',
    passkey_required: 'Sign in with a passkey before adding another passkey.',
    recovery_already_pending: 'A recovery request is already pending for this account.',
    recovery_unavailable: 'That recovery request is no longer available.',
    sign_in_required: 'Your session has ended. Sign in and try again.',
    file_too_large: 'This file is larger than 1 MB. Export fewer columns or split it, then stage each part.',
    batch_unavailable: 'That staged export is no longer open.',
    proposal_stale: 'The target changed after the agent filed this, so it was rejected as stale.',
    proposal_expired: 'This proposal expired before it was approved.',
    proposal_decided: 'This proposal has already been decided.',
    second_administrator_required: 'Another administrator must approve a change to your own account.',
    invalid_passkey: 'That passkey could not approve this proposal.',
    invalid_label: 'Enter a label of up to 80 characters.',
    invalid_attribute: 'Enter a valid key, a label, and at least one value for a choice field.',
    attribute_type_fixed: 'That key already has a different type or choices. Choose a new key.',
    invalid_admin_service_name: 'Enter a service app name of up to 80 characters.',
    invalid_admin_service_purpose: 'Describe the service app’s purpose in up to 1,000 characters.',
    invalid_admin_service_owner: 'Choose an active administrator or owner for this service app.',
    invalid_admin_service_scopes: 'Select at least one supported Admin API scope.',
    invalid_admin_service_jwks: 'Paste a public JWKS containing one to five RS256 or ES256 signing keys. Do not include private key material.',
    invalid_admin_service_resources: 'Enter resource limits as a JSON object with people, groups or apps arrays of IDs. Use ["*"] for all, or [] for none.',
    invalid_network_zone_ranges: 'Enter up to 100 IPv4 or IPv6 addresses or CIDR ranges.',
    invalid_network_zone_sample: 'Enter one IPv4 or IPv6 address to test.',
    network_zone_preview_changed: 'The app or its network zone changed. Preview again before publishing.',
    invalid_admin_service_ips: 'Enter exact IPv4/IPv6 addresses or CIDR ranges, one per line.',
    invalid_admin_service_expiry: 'Choose an expiry in the future, within 365 days.',
    admin_service_conflict: 'This service app or your authority changed. Refresh the page before trying again.',
    admin_service_not_found: 'This service app is no longer available. Refresh the page.',
  }
  const localizedError = (copy, error) => {
    if (!copy) return error instanceof Error ? error.message : 'Auth could not complete that request.'
    if (Object.hasOwn(copy, error?.code)) {
      const message = copy[error.code]
      if (!message.includes('{wait}')) return message
      if (!Number.isSafeInteger(error.retryAfter) || error.retryAfter <= 0) return copy.requestFailed
      const wait = new Intl.NumberFormat(root.lang, { style: 'unit', unit: 'second', unitDisplay: 'long' }).format(error.retryAfter)
      return message.replace('{wait}', wait)
    }
    if (['temporary_pass_unavailable', 'temporary_pass_target_refused', 'temporary_pass_target_changed', 'temporary_pass_authority_changed'].includes(error?.code)) return copy.temporaryPassRefused ?? copy.requestFailed
    return copy.requestFailed
  }
  const requestJSON = async (path, payload, accept) => {
    const response = await fetch(organizationPath(path), {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'content-type': 'application/json', ...(accept ? {accept} : {}) },
      body: JSON.stringify(payload),
    })
    let body = null
    try { body = await response.json() } catch {}
    if (!response.ok) {
      const code = typeof body?.error === 'string' ? body.error : ''
      throw Object.assign(new Error(friendlyErrors[code] || (typeof body?.message === 'string' ? body.message : 'Auth could not complete that request. Try again.')), { code, retryAfter: body?.retryAfter })
    }
    return body || {}
  }
  for (const form of document.querySelectorAll('[data-password-policies]')) {
    const list = form.querySelector('[data-password-groups]')
    const template = form.querySelector('[data-password-group-template]')
    const add = form.querySelector('[data-password-add]')
    const preview = form.querySelector('[data-password-preview]')
    const publish = form.querySelector('[type=submit]')
    const status = form.querySelector('[data-password-status]')
    const details = form.querySelector('[data-password-preview-details]')
    const summary = details.querySelector('summary')
    const people = form.querySelector('[data-password-people]')
    const publishedRows = [...people.childNodes]
    const groupCount = template.content.querySelectorAll('option[value]:not([value=""])').length
    let reviewed = null
    const rules = () => [...list.querySelectorAll('[data-password-group]')]
    const payload = () => {
      const readRule = fieldset => ({
        minLength: fieldset.querySelector('[name=minLength]').valueAsNumber,
        required: [...fieldset.querySelectorAll('[name=required]:checked')].map(input => input.value),
        lockoutAttempts: fieldset.querySelector('[name=lockoutAttempts]').valueAsNumber,
        lockoutMinutes: fieldset.querySelector('[name=lockoutMinutes]').valueAsNumber || null,
      })
      return {
        revision: form.elements.revision.value,
        enabled: form.elements.enabled.checked,
        defaultPolicy: readRule(form.querySelector('[data-password-default]')),
        groupPolicies: rules().map(fieldset => ({groupId: fieldset.querySelector('select').value, ...readRule(fieldset)})),
      }
    }
    const resetPreview = () => {
      reviewed = null
      publish.disabled = true
      status.textContent = 'Preview affected employees before publishing.'
      summary.textContent = 'Published policy assignments'
      people.replaceChildren(...publishedRows)
    }
    const updateOrder = () => {
      const rows = rules()
      add.disabled = rows.length >= groupCount
      rows.forEach((row, index) => {
        row.querySelector('[data-password-priority]').textContent = 'Priority ' + (index + 1)
        const groupId = 'password-group-' + index
        row.querySelector('select').id = groupId
        row.querySelector('label[for]').htmlFor = groupId
        row.querySelector('[data-password-move="-1"]').disabled = index === 0
        row.querySelector('[data-password-move="1"]').disabled = index === rows.length - 1
      })
    }
    updateOrder()
    form.addEventListener('input', resetPreview)
    add.addEventListener('click', () => {
      list.append(template.content.cloneNode(true))
      updateOrder()
      resetPreview()
      list.lastElementChild.querySelector('select').focus()
    })
    list.addEventListener('click', event => {
      const button = event.target.closest('[data-password-remove],[data-password-move]')
      if (!button) return
      const row = button.closest('[data-password-group]')
      if (button.hasAttribute('data-password-remove')) {
        row.remove()
        updateOrder()
        const focus = add.disabled ? preview : add
        focus.focus()
      } else {
        if (button.dataset.passwordMove === '-1') row.previousElementSibling.before(row)
        else row.nextElementSibling.after(row)
        updateOrder()
        const focus = button.disabled ? row.querySelector('[data-password-move]:enabled') : button
        focus.focus()
      }
      resetPreview()
    })
    preview.addEventListener('click', async () => {
      if (!form.reportValidity()) return
      resetPreview()
      const draft = payload(), snapshot = JSON.stringify(draft)
      preview.disabled = true
      try {
        const result = await requestJSON('/api/auth/factors/password/preview', draft)
        if (JSON.stringify(payload()) !== snapshot) return
        const labels = new Map(result.groups.map(([groupId, name], index) => [groupId, name + ' (priority ' + (index + 1) + ')']))
        const rows = result.people.map(person => {
          const row = Object.assign(document.createElement('div'), {className: 'data-row'})
          row.append(
            Object.assign(document.createElement('strong'), {textContent: person.name}),
            Object.assign(document.createElement('span'), {textContent: person.email}),
            Object.assign(document.createElement('span'), {textContent: labels.get(person.groupId) || 'Default policy'}),
          )
          return row
        })
        people.replaceChildren(...(rows.length ? rows : [Object.assign(document.createElement('p'), {textContent: 'No eligible employees.'})]))
        summary.textContent = 'Draft policy assignments'
        details.open = true
        reviewed = {snapshot, proof: result.previewProof}
        publish.disabled = false
        status.textContent = 'Draft preview ready. Publishing requires a recent email confirmation.'
      } catch (error) {
        status.textContent = error.message
      } finally {
        preview.disabled = false
      }
    })
    form.addEventListener('submit', async event => {
      event.preventDefault()
      const draft = payload()
      if (publish.disabled || JSON.stringify(draft) !== reviewed?.snapshot) return
      publish.disabled = true
      try {
        await requestJSON(form.action, {...draft, previewProof: reviewed.proof})
        window.location.reload()
      } catch (error) {
        if (error.code === 'password_preview_required') resetPreview()
        status.textContent = error.message
        publish.disabled = JSON.stringify(payload()) !== reviewed?.snapshot
      }
    })
  }
  for (const form of document.querySelectorAll('[data-abuse-autosave]')) {
    const status = form.querySelector('[data-abuse-save-status]')
    let timer, saving = false, dirty = false
    const save = async () => {
      clearTimeout(timer)
      if (saving || !dirty) return
      if (!form.checkValidity()) { status.textContent = 'Enter valid limits to save.'; return }
      saving = true
      status.textContent = 'Saving changes…'
      try {
        while (dirty && form.checkValidity()) {
          dirty = false
          await requestJSON(form.action, Object.fromEntries(new FormData(form)))
        }
        status.textContent = dirty ? 'Enter valid limits to save.' : 'Changes saved.'
      } catch (error) {
        dirty = true
        status.textContent = error.message + ' Changes have not been saved. Edit a field to try again.'
        showStatus(error.message, 'error')
      } finally { saving = false }
    }
    form.addEventListener('input', () => {
      dirty = true
      status.textContent = 'Changes pending…'
      clearTimeout(timer)
      timer = setTimeout(save, 400)
    })
    form.addEventListener('submit', event => { event.preventDefault(); dirty = true; save() })
  }
  const localPath = value => typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') && !/[\\\r\n]/.test(value) ? value : '/app/account'
  const decodeBase64Url = value => {
    const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4)
    return Uint8Array.from(atob(padded), char => char.charCodeAt(0))
  }
  const encodeBase64Url = value => {
    const bytes = new Uint8Array(value)
    let binary = ''
    for (const byte of bytes) binary += String.fromCharCode(byte)
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
  }
  const credentialJSON = credential => {
    const response = credential.response
    const serialized = {
      id: credential.id,
      rawId: encodeBase64Url(credential.rawId),
      type: credential.type,
      response: { clientDataJSON: encodeBase64Url(response.clientDataJSON) },
      clientExtensionResults: credential.getClientExtensionResults?.() || {},
    }
    if (credential.authenticatorAttachment) serialized.authenticatorAttachment = credential.authenticatorAttachment
    if ('attestationObject' in response) {
      serialized.response.attestationObject = encodeBase64Url(response.attestationObject)
      if (typeof response.getTransports === 'function') serialized.response.transports = response.getTransports()
    }
    if ('authenticatorData' in response) serialized.response.authenticatorData = encodeBase64Url(response.authenticatorData)
    if ('signature' in response) serialized.response.signature = encodeBase64Url(response.signature)
    if ('userHandle' in response) serialized.response.userHandle = response.userHandle ? encodeBase64Url(response.userHandle) : null
    return serialized
  }
  const creationOptions = options => ({
    ...options,
    challenge: decodeBase64Url(options.challenge),
    user: { ...options.user, id: decodeBase64Url(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map(item => ({ ...item, id: decodeBase64Url(item.id) })),
  })
  const requestOptions = options => ({
    ...options,
    challenge: decodeBase64Url(options.challenge),
    allowCredentials: (options.allowCredentials || []).map(item => ({ ...item, id: decodeBase64Url(item.id) })),
  })
  const passkeyError = (error, copy) => {
    if (error?.name === 'NotAllowedError') return copy?.passkeyCanceled ?? 'The passkey request was canceled or no credential was selected.'
    if (error?.name === 'NotSupportedError') return copy?.passkeyUnsupported ?? 'This browser does not support passkey sign-in.'
    if (copy) return localizedError(copy, error)
    return error instanceof Error ? error.message : 'Auth could not complete the passkey request.'
  }
  const enrollPasskey = async button => {
    if (!navigator.credentials?.create || !window.PublicKeyCredential) {
      showStatus('This browser does not support passkey registration.', 'error')
      return
    }
    button.disabled = true
    showStatus('Waiting for your passkey…')
    try {
      const started = await requestJSON('/auth/identity/passkeys/register/options', {})
      const credential = await navigator.credentials.create({ publicKey: creationOptions(started.options) })
      if (!credential) throw new Error('No passkey was created.')
      await requestJSON('/auth/identity/passkeys/register/verify', {
        response: credentialJSON(credential),
        transaction: started.transaction,
      })
      showStatus('Passkey registered. Refreshing account details…', 'success')
      window.setTimeout(() => window.location.reload(), 350)
    } catch (error) {
      showStatus(passkeyError(error), 'error')
      button.disabled = false
    }
  }
  const authenticatePasskey = async button => {
    if (!navigator.credentials?.get || !window.PublicKeyCredential) {
      showStatus(signInCopy?.passkeyUnsupported ?? 'This browser does not support passkey sign-in.', 'error')
      return
    }
    button.disabled = true
    showStatus(signInCopy?.waiting ?? 'Waiting for your passkey…')
    try {
      const returnTo = localPath(button.dataset.returnTo)
      const started = await requestJSON('/auth/identity/passkeys/authenticate/options', { returnTo, ...(button.hasAttribute('data-desktop-step-up') ? { desktopStepUp: true } : {}) })
      const credential = await navigator.credentials.get({ publicKey: requestOptions(started.options) })
      if (!credential) throw new Error('No passkey was selected.')
      const result = await requestJSON('/auth/identity/passkeys/authenticate/verify', {
        response: credentialJSON(credential),
        transaction: started.transaction,
      })
      if (result.reproof) {
        showStatus(signInCopy?.reproof ?? 'A recent email confirmation is required. Check your email and open its link in this browser.', 'success')
        button.disabled = false
        return
      }
      window.location.assign(organizationPath(localPath(result.returnTo || returnTo)))
    } catch (error) {
      const message = button.hasAttribute('data-country-passkey') && error?.code === 'invalid_passkey'
        ? signInCopy?.invalidCountryPasskey ?? 'That passkey cannot sign in. Try another registered passkey.'
        : !signInCopy && error?.code === 'invalid_passkey'
          ? 'That passkey cannot sign in. Try another registered passkey, or request an email link.'
          : passkeyError(error, signInCopy)
      showStatus(message, 'error')
      button.disabled = false
    }
  }

  // One exact approval: a passkey signature over a challenge naming this proposal.
  const approveProposal = async button => {
    if (!navigator.credentials?.get || !window.PublicKeyCredential) {
      showStatus('This browser does not support passkeys.', 'error')
      return
    }
    button.disabled = true
    showStatus('Waiting for your passkey…')
    try {
      const started = await requestJSON('/api/auth/agents/approve/options', { proposalId: button.dataset.proposalApprove })
      const credential = await navigator.credentials.get({ publicKey: requestOptions(started.options) })
      if (!credential) throw new Error('No passkey was selected.')
      await requestJSON('/api/auth/agents/approve', { transaction: started.transaction, response: credentialJSON(credential) })
      showStatus('Approved and done. Refreshing…', 'success')
      window.setTimeout(() => window.location.reload(), 350)
    } catch (error) {
      showStatus(passkeyError(error), 'error')
      if (['proposal_stale', 'proposal_expired', 'proposal_decided'].includes(error?.code)) window.setTimeout(() => window.location.reload(), 1500)
      else button.disabled = false
    }
  }

  const confirmDelegatedTask = async (button, action) => {
    if (!navigator.credentials?.get || !window.PublicKeyCredential) return showStatus('This browser does not support passkeys.', 'error')
    button.disabled = true
    try {
      const task = { grantId: button.dataset.delegationApprove || button.dataset.delegationConsent, effectDigest: button.dataset.effectDigest }
      const started = await requestJSON(action === 'consent' ? '/api/auth/delegations/consent/options' : '/api/auth/delegations/approval/options', task)
      const credential = await navigator.credentials.get({ publicKey: requestOptions(started.options) })
      if (!credential) throw new Error('No passkey was selected.')
      await requestJSON('/api/auth/delegations/' + action, { ...task, ...(action === 'consent' ? {decision:'consent'} : {}), transaction: started.transaction, response: credentialJSON(credential) })
      window.location.reload()
    } catch (error) { showStatus(passkeyError(error), 'error'); button.disabled = false }
  }

  const storedTheme = (() => {
    try { return localStorage.getItem('auth-theme') } catch { return null }
  })()
  if (storedTheme === 'light' || storedTheme === 'dark') root.dataset.theme = storedTheme
  const resolvedTheme = () => root.dataset.theme || (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  const updateThemeButton = () => {
    const dark = resolvedTheme() === 'dark'
    for (const button of document.querySelectorAll('[data-theme-toggle]')) button.setAttribute('aria-pressed', String(dark))
  }
  updateThemeButton()
  // On a phone the nav is one scrolling row: open it on the current page's entry, whole at the left edge, with a fade when more follows.
  const menu = document.querySelector('.sidebar nav')
  if (menu) {
    const left = entry => entry.getBoundingClientRect().left - menu.getBoundingClientRect().left + menu.scrollLeft
    // Entries past an edge fade out, so a clipped one reads as more to scroll to.
    const fade = () => {
      const more = menu.scrollWidth > menu.clientWidth
      if (!more) { delete menu.dataset.scrolls; return }
      menu.dataset.scrolls = ''
      const edge = menu.getBoundingClientRect(), cut = [...menu.children].map(entry => entry.getBoundingClientRect())
      menu.style.setProperty('--fade-left', cut.some(box => box.left < edge.left - 1 && box.right > edge.left + 1) ? '28px' : '0px')
      menu.style.setProperty('--fade-right', cut.some(box => box.left < edge.right - 1 && box.right > edge.right + 1) ? '28px' : '0px')
    }
    const open = () => {
      const active = menu.querySelector('a.active')
      if (active && menu.scrollWidth > menu.clientWidth) {
        menu.scrollLeft = left(active)
        // Start on a whole entry when that keeps the current one whole too.
        const first = [...menu.children].find(entry => left(entry) + entry.offsetWidth > menu.scrollLeft + 1)
        if (first && left(first) < menu.scrollLeft - 1 && left(active) + active.offsetWidth <= left(first) + menu.clientWidth) menu.scrollLeft = left(first)
      }
      fade()
    }
    menu.addEventListener('scroll', fade, { passive: true })
    open()
    // Fonts change the entries' widths: place the row again once they are in.
    document.fonts?.ready.then(open)
  }
  document.addEventListener('click', event => {
    const themeButton = event.target.closest('[data-theme-toggle]')
    if (themeButton) {
      const next = resolvedTheme() === 'dark' ? 'light' : 'dark'
      root.dataset.theme = next
      try { localStorage.setItem('auth-theme', next) } catch {}
      updateThemeButton()
      return
    }
    const openButton = event.target.closest('[data-open-dialog]')
    if (openButton) {
      const dialog = document.getElementById(openButton.dataset.openDialog)
      if (dialog?.showModal) dialog.showModal()
      dialog?.querySelector('input:not([type=hidden])')?.focus()
      return
    }
    const closeButton = event.target.closest('[data-close-dialog]')
    if (closeButton) {
      closeButton.closest('dialog')?.close()
      return
    }
    const enrollButton = event.target.closest('[data-passkey-enroll]')
    if (enrollButton) void enrollPasskey(enrollButton)
    const loginButton = event.target.closest('[data-passkey-authenticate]')
    if (loginButton) void authenticatePasskey(loginButton)
    const delegationButton = event.target.closest('[data-delegation-approve]')
    if (delegationButton) void confirmDelegatedTask(delegationButton, 'approve')
    const consentButton = event.target.closest('[data-delegation-consent]')
    if (consentButton) void confirmDelegatedTask(consentButton, 'consent')
    const approveButton = event.target.closest('[data-proposal-approve]')
    if (approveButton) void approveProposal(approveButton)
  })

  document.addEventListener('change', event => {
    if (!event.target.matches('[data-diagnostic-issue]')) return
    const form = event.target.closest('[data-diagnostic-form]')
    for (const field of form.querySelectorAll('[data-diagnostic-field]')) {
      const active = field.dataset.diagnosticField === event.target.value
      field.hidden = !active
      field.querySelector('input').required = active
    }
  })

  document.addEventListener('submit', async event => {
    const passwordForm = event.target.closest('form[data-password-sign-in],form[data-password-recovery]')
    if (passwordForm) {
      event.preventDefault()
      const button = event.submitter || passwordForm.querySelector('button')
      const payload = Object.fromEntries(new FormData(passwordForm))
      const operation = passwordForm.dataset.passwordRecovery
      button.disabled = true
      try {
        if (operation) {
          if (!navigator.credentials?.get || !window.PublicKeyCredential) throw new Error('This browser does not support passkey verification.')
          showStatus('Waiting for your passkey…')
          const started = await requestJSON('/auth/identity/password/options', { operation })
          const credential = await navigator.credentials.get({ publicKey: requestOptions(started.options) })
          if (!credential) throw new Error('No passkey was selected.')
          const result = await requestJSON(passwordForm.action, { ...payload, operation, transaction: started.transaction, response: credentialJSON(credential) })
          passwordForm.reset()
          showStatus(result.message, 'success')
        } else {
          const result = await requestJSON(passwordForm.action, payload)
          window.location.assign(organizationPath(localPath(result.returnTo)))
        }
      } catch (error) {
        showStatus(error?.code === 'invalid_passkey' ? 'Use a passkey registered to this account.' : passkeyError(error), 'error')
      } finally {
        button.disabled = false
      }
      return
    }
    const federationTest = event.target.closest('form[data-federation-test]')
    if (federationTest) {
      event.preventDefault()
      const fields = new FormData(federationTest), button = event.submitter
      if (button) button.disabled = true
      try {
        const result = await requestJSON(federationTest.action, {id: fields.get('id'), subject: fields.get('subject')}, 'application/json')
        window.location.assign(result.redirect)
      } catch (error) { showStatus(error.message, 'error'); if (button) button.disabled = false }
      return
    }
    const setup = event.target.closest('form[data-source-create],form[data-federation-create]')
    if (setup) {
      event.preventDefault()
      const button = setup.querySelector('button[type=submit],button:not([type])')
      const fields = new FormData(setup), source = setup.hasAttribute('data-source-create')
      const output = setup.querySelector(source ? '[data-source-result]' : '[data-federation-result]')
      if (button) button.disabled = true
      try {
        let payload
        if (source) {
          payload = Object.fromEntries(fields)
          payload.fields = fields.getAll('fields')
          payload.confirm = fields.has('confirm')
          if (!payload.baseUrl) delete payload.baseUrl
          if (!payload.credential) delete payload.credential
        } else payload = {domain: fields.get('domain'), provider: JSON.parse(fields.get('provider')), confirm: fields.has('confirm')}
        const result = await requestJSON(setup.action, payload)
        if (source && result.ingressToken) {
          setup.reset()
          output.replaceChildren()
          const explanation = document.createElement('p')
          explanation.textContent = 'Copy this scoped SCIM credential now. It is shown once. Endpoint: ' + result.scimBase
          const label = document.createElement('label')
          label.textContent = 'One-time SCIM credential'
          const credential = document.createElement('textarea')
          credential.readOnly = true
          credential.value = result.ingressToken
          label.append(credential)
          const link = document.createElement('a')
          link.href = organizationPath('/app/move-in')
          link.textContent = 'Open source dashboard'
          output.append(explanation, label, link)
        } else window.location.assign(organizationPath('/app/move-in' + (source && result.snapshotId ? '?sourceSnapshot=' + encodeURIComponent(result.snapshotId) : !source ? '?federation=' + encodeURIComponent(result.id) : '')))
      } catch (error) { output.textContent = error.message; if (button) button.disabled = false }
      return
    }

    const registration = event.target.closest('form[data-delegated-agent-register]')
    if (registration) {
      event.preventDefault()
      const button = registration.querySelector('button[type=submit],button:not([type])')
      if (button) button.disabled = true
      const output = registration.querySelector('[data-task-agent-result]')
      try {
        const fields = new FormData(registration)
        const payload = Object.fromEntries(fields)
        payload.appIds = fields.getAll('appIds')
        payload.personIds = fields.getAll('personIds')
        payload.jwks = JSON.parse(payload.jwks)
        payload.expiresAt = new Date(payload.expiresAt).valueOf()
        await requestJSON('/api/auth/delegations/agents/register', payload)
        window.location.reload()
      } catch (error) { output.textContent = error.message; if (button) button.disabled = false }
      return
    }

    const upload = event.target.closest('form[data-move-in-upload]')
    if (upload) {
      event.preventDefault()
      const file = upload.querySelector('input[type=file]')?.files?.[0]
      if (!file) return
      const submitter = event.submitter
      if (submitter) submitter.disabled = true
      showStatus('Reading and staging the file…')
      try {
        if (file.size > 1048576) throw new Error(friendlyErrors.file_too_large)
        const result = await requestJSON(upload.action, { fileName: file.name, exportDate: new FormData(upload).get('exportDate'), text: await file.text() })
        window.location.assign(organizationPath(`/app/move-in?batch=${encodeURIComponent(result.batchId)}`))
      } catch (error) {
        showStatus(error instanceof Error ? error.message : 'Auth could not stage that file.', 'error')
        if (submitter) submitter.disabled = false
      }
      return
    }
    const mint = event.target.closest('form[data-agent-mint]')
    if (mint) {
      event.preventDefault()
      const submitter = event.submitter
      if (submitter) submitter.disabled = true
      try {
        const result = await requestJSON(mint.action, { label: new FormData(mint).get('label') })
        // Shown here once; reloading the page clears it.
        const panel = document.querySelector('[data-agent-secret]'), field = document.querySelector('[data-agent-secret-value]')
        field.value = result.key
        panel.hidden = false
        field.focus()
        field.select()
        mint.reset()
        showStatus(`Key “${result.label}” minted. Copy it now: it is not shown again. Reload to see it in the list.`, 'success')
      } catch (error) {
        showStatus(error instanceof Error ? error.message : 'Auth could not mint a key.', 'error')
      }
      if (submitter) submitter.disabled = false
      return
    }
    const linkToken = event.target.closest('form[data-link-token]')
    if (linkToken) {
      event.preventDefault()
      const submitter = event.submitter
      if (submitter) submitter.disabled = true
      try {
        const result = await requestJSON(linkToken.action, { origin: new FormData(linkToken).get('origin') })
        // The envelope rer setup reads; shown here once.
        const panel = document.querySelector('[data-link-token-output]'), field = document.querySelector('[data-link-token-value]')
        field.value = JSON.stringify(result, null, 2)
        panel.hidden = false
        field.focus()
        field.select()
        showStatus(`Link token for ${result.origin} created. Copy it now: it is not shown again.`, 'success')
      } catch (error) {
        showStatus(error instanceof Error ? error.message : 'Auth could not create a link token.', 'error')
      }
      if (submitter) submitter.disabled = false
      return
    }
    const mapping = event.target.closest('form[data-mapping-form]')
    if (mapping) {
      event.preventDefault()
      const payload = Object.fromEntries(new FormData(mapping))
      payload.personIds = new FormData(mapping).getAll('personIds')
      const result = mapping.querySelector('[data-mapping-result]'), save = mapping.querySelector('[data-mapping-save]')
      save.disabled = true
      try {
        const preview = await requestJSON(mapping.action, payload)
        result.textContent = preview.message
        save.disabled = false
        save.onclick = async () => {
          save.disabled = true
          try { await requestJSON('/api/auth/mapping/save', { ...payload, version: preview.version, digest: preview.digest }); window.location.reload() }
          catch (error) { result.textContent = error.message }
        }
      } catch (error) { result.textContent = error.message }
      return
    }
    const zone = event.target.closest('form[data-network-zone]')
    if (zone) {
      event.preventDefault()
      const values = () => Object.fromEntries(new FormData(zone))
      const payload = values(), previewButton = zone.querySelector('[data-zone-preview]')
      const publish = zone.querySelector('[data-zone-publish]'), output = zone.querySelector('[data-zone-result]')
      previewButton.disabled = publish.disabled = true
      output.textContent = 'Checking the draft…'
      try {
        const preview = await requestJSON(zone.action, payload)
        const current = values()
        if (current.ranges !== payload.ranges || current.sampleIp !== payload.sampleIp) return
        const describe = result => result.allowed ? `Allowed (${result.rule})` : `Denied (${result.reason})`
        output.textContent = `${preview.addressEvidence}. Current: ${describe(preview.current)}. Draft: ${describe(preview.proposed)}.` +
          (preview.invalidatesOidcCodes ? ' Publishing cancels outstanding OIDC authorization codes for this app.' : '') +
          (preview.changed ? '' : ' There are no changes to publish.')
        publish.disabled = !preview.changed
        publish.onclick = async () => {
          previewButton.disabled = publish.disabled = true
          try {
            await requestJSON('/api/auth/company-apps/network-zone/publish', { ...payload, digest: preview.digest })
            window.location.reload()
          } catch (error) {
            output.textContent = error.message
            previewButton.disabled = false
          }
        }
      } catch (error) { output.textContent = error.message }
      finally { previewButton.disabled = false }
      return
    }
    const form = event.target.closest('form[data-auth-action]')
    if (!form) return
    event.preventDefault()
    if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) return
    const scope = form.closest('[data-action-copy]')
    const copy = scope ? JSON.parse(scope.dataset.actionCopy) : signInCopy
    const status = (message, kind) => showStatus(message, kind, scope)
    const submitter = event.submitter
    if (submitter) submitter.disabled = true
    if (form.hasAttribute('data-ssh-options')) {
      const issue = document.querySelector('[data-ssh-issue]')
      issue.hidden = true
      const output = document.querySelector('[data-ssh-result]')
      output.hidden = true
      const download = output.querySelector('[data-ssh-download]')
      if (download.hasAttribute('href')) URL.revokeObjectURL(download.href)
      download.removeAttribute('href')
    }
    // A repeated field, such as the selected move-in rows, is sent as a list.
    const payload = {}
    for (const [key, value] of new FormData(form).entries()) payload[key] = key in payload ? [payload[key], value].flat() : value
    if (form.hasAttribute('data-notification-settings')) {
      const values = new FormData(form)
      for (const key of ['emailEnabled', 'newDevice', 'factorEnrolled', 'slackEnabled', 'endSessionsOnReport', 'confirm']) payload[key] = values.has(key)
    }
    if (form.hasAttribute('data-notification-resolve')) payload.confirm = payload.confirm === 'true'
    if (form.hasAttribute('data-source-approve')) {
      const values = new FormData(form)
      payload.confirm = values.has('confirm')
      payload.confirmHeld = values.has('confirmHeld')
    }
    if (form.hasAttribute('data-source-disable')) payload.confirm = payload.confirm === 'true'
    if (form.hasAttribute('data-federation-confirm')) {
      delete payload.csrf
      payload.confirm = payload.confirm === 'true' || payload.confirm === 'on'
      payload.revision = Number(payload.revision)
    }
    if (form.hasAttribute('data-campaign-create')) {
      const values = new FormData(form)
      for (const key of ['confirm', 'employeeConsent', 'managerConsent', 'administratorConsent']) payload[key] = values.has(key)
      for (const key of ['startsAt', 'deadlineAt', 'cutoverAt']) payload[key] = new Date(payload[key]).getTime()
      payload.rows = values.getAll('rows').map(Number)
    }
    if (form.hasAttribute('data-campaign-exempt')) payload.confirm = new FormData(form).has('confirm')
    if (form.hasAttribute('data-hook-register')) {
      const target = payload.target || '', colon = target.indexOf(':')
      if (colon > 0) payload[target.slice(0, colon) === 'app' ? 'appId' : 'clientId'] = target.slice(colon + 1)
      delete payload.target
      payload.allowedFields = String(payload.allowedFields || '').split(/[\s,]+/).filter(Boolean)
      payload.timeoutMs = Number(payload.timeoutMs)
      payload.failClosed = payload.failClosed !== 'false'
    }
    status(copy?.sending ?? 'Sending request…')
    try {
      if (form.hasAttribute('data-admin-service-create')) {
        payload.scopes = new FormData(form).getAll('scopes')
        if (!payload.scopes.length) throw new Error(friendlyErrors.invalid_admin_service_scopes)
        try { payload.jwks = JSON.parse(payload.jwks) }
        catch { throw new Error('Public signing keys must be valid JWKS JSON.') }
        if (!Array.isArray(payload.jwks?.keys) || !payload.jwks.keys.length || payload.jwks.keys.some(key => !key || typeof key !== 'object' || ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some(part => Object.hasOwn(key, part)))) throw new Error(friendlyErrors.invalid_admin_service_jwks)
        if (String(payload.resources || '').trim()) {
          try { payload.resources = JSON.parse(payload.resources) }
          catch { throw new Error('Resource limits must be valid JSON, or leave the field blank for unrestricted resources.') }
        } else delete payload.resources
        payload.allowedIps = String(payload.allowedIps || '').split(/[\s,]+/).filter(Boolean)
        const expiry = new Date(payload.expiresAt).getTime(), now = Date.now()
        if (!Number.isFinite(expiry) || expiry <= now || expiry > now + 365 * 86400000) throw new Error(friendlyErrors.invalid_admin_service_expiry)
        payload.expiresAt = new Date(expiry).toISOString()
      }
      if (form.hasAttribute('data-followup-settings')) {
        const values = new FormData(form)
        payload.enabled = values.has('enabled')
        payload.confirm = values.has('confirm')
        payload.calendar = {timezone: payload.timezone, at: payload.at, weekdays: values.getAll('weekdays').map(Number), holidays: String(payload.holidays || '').split(/[\s,]+/).filter(Boolean)}
        payload.recipients = values.getAll('recipients')
        payload.escalationRecipients = values.getAll('escalationRecipients')
        payload.reminderBusinessDays = Number(payload.reminderBusinessDays)
        payload.deadlineBusinessDays = Number(payload.deadlineBusinessDays)
      }
      if (form.hasAttribute('data-followup-schedule')) {
        payload.dueBusinessDays = Number(payload.dueBusinessDays)
        payload.deadlineBusinessDays = Number(payload.deadlineBusinessDays)
      }
      const result = await requestJSON(form.action, payload)
      if (form.hasAttribute('data-ssh-options')) {
        const current = new FormData(form)
        if (current.get('targetId') !== payload.targetId || current.get('publicKey') !== payload.publicKey) {
          showStatus('The server group or key changed. Prepare a new verification command.')
          if (submitter) submitter.disabled = false
          return
        }
        const issue = document.querySelector('[data-ssh-issue]')
        issue.reset()
        issue.elements.namedItem('transaction').value = result.transaction
        const command = issue.querySelector('[data-ssh-command]')
        command.value = `printf '%s' '${result.message}' | ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n auth-ssh`
        issue.hidden = false
        command.focus()
        showStatus('Verification command ready.', 'success')
        if (submitter) submitter.disabled = false
        return
      }
      if (form.hasAttribute('data-ssh-issue')) {
        const output = document.querySelector('[data-ssh-result]')
        const download = output.querySelector('[data-ssh-download]')
        download.href = URL.createObjectURL(new Blob([result.certificate], { type: 'text/plain' }))
        form.reset()
        form.hidden = true
        output.hidden = false
        download.focus()
        showStatus(`Certificate issued. It expires at ${new Date(result.expiresAt).toLocaleTimeString()}.`, 'success')
        if (submitter) submitter.disabled = false
        return
      }
      if (form.hasAttribute('data-password-signin')) { window.location.assign(organizationPath(localPath(result.returnTo))); return }
      if (form.hasAttribute('data-diagnostic-form')) { window.location.assign(organizationPath(localPath(result.redirect))); return }
      if (form.hasAttribute('data-refresh-consent')) { window.location.assign(result.redirect); return }
      if (form.hasAttribute('data-organization-switch')) { window.location.assign(result.redirect); return }
      if (form.hasAttribute('data-organization-create')) {
        const output = form.querySelector('[data-organization-result]')
        output.replaceChildren(Object.assign(document.createElement('a'), { href: result.signInPath, textContent: `Sign in to ${result.name} and enroll its passkey` }))
        showStatus('Organization created. Confirm your email in its sign-in page to establish your membership.', 'success')
        return
      }
      if (form.hasAttribute('data-device-pair-start')) {
        form.querySelector('[data-device-command]').textContent = `node ./linux-device.mjs pair ${result.issuer} ${result.pairing}`
        form.querySelector('[data-device-pair-command]').hidden = false
        const finish = document.querySelector('[data-device-pair-finish]')
        finish.querySelector('[name="pairing"]').value = result.pairing
        finish.hidden = false
        showStatus('Pairing started. Run the connector command and paste its response.', 'success')
        if (submitter) submitter.disabled = false
        return
      }
      if (form.hasAttribute('data-factor-enroll')) {
        form.querySelector('[data-factor-secret]').textContent = result.secret
        form.querySelector('[data-factor-enrollment]').hidden = false
        const confirm = document.querySelector('[data-factor-confirm]')
        confirm.querySelector('[name="id"]').value = result.id
        confirm.hidden = false
        showStatus('Secret shown once. Confirm a current authenticator code.', 'success')
        return
      }
      if (form.hasAttribute('data-factor-codes')) {
        const output = form.querySelector('[data-factor-code-list]')
        output.textContent = result.codes.join('\n')
        output.hidden = false
        output.focus()
        showStatus(result.message, 'success')
        return
      }
      const isEmailRequest = form.hasAttribute('data-email-request')
      if (isEmailRequest) {
        status(copy?.emailSent ?? (result.message || 'If this address can sign in, a link has been sent.'), 'success')
        form.reset()
        if (submitter) submitter.disabled = false
        return
      }
      if (form.dataset.redirect) {
        window.location.assign(organizationPath(localPath(form.dataset.redirect)))
        return
      }
      if (form.dataset.reload === 'true') {
        status(copy?.refreshing ?? 'Request completed. Refreshing current data…', 'success')
        window.setTimeout(() => window.location.reload(), 350)
        return
      }
      showStatus(typeof result.message === 'string' ? result.message : 'Request completed.', 'success')
    } catch (error) {
      if (form.hasAttribute('data-ssh-issue') && ['invalid_ssh_key_proof', 'invalid_challenge', 'ssh_access_denied'].includes(error?.code)) {
        form.reset()
        form.hidden = true
        document.querySelector('[data-ssh-options] button').focus()
      }
      if (['local_email_step_up_required', 'person_already_exists'].includes(error?.code)) form.closest('dialog')?.close()
      status(form.hasAttribute('data-ssh-issue') && error?.code === 'invalid_challenge' ? 'The verification command expired or was already used. Prepare a new command.' : localizedError(copy, error), 'error')
      if (submitter) submitter.disabled = false
    }
  })

  document.querySelectorAll('[data-network-zone]').forEach(form => form.addEventListener('input', () => {
    form.querySelector('[data-zone-publish]').disabled = true
    form.querySelector('[data-zone-result]').textContent = 'Preview the draft before publishing.'
  }))
  document.querySelectorAll('[data-mapping-form]').forEach(form => form.addEventListener('input', () => { form.querySelector('[data-mapping-save]').disabled = true }))
  document.querySelector('[data-ssh-options]')?.addEventListener('input', () => {
    const issue = document.querySelector('[data-ssh-issue]')
    if (!issue.hidden) {
      issue.reset()
      issue.hidden = true
      showStatus('The server group or key changed. Prepare a new verification command.')
    }
  })

  const countdowns = Array.from(document.querySelectorAll('[data-campaign-cutover]'))
  if (countdowns.length) {
    const update = () => { for (const item of countdowns) {
      const minutes = Math.max(0, Math.ceil((Number(item.dataset.campaignCutover) - Date.now()) / 60000))
      item.textContent = minutes ? `${Math.floor(minutes / 1440)} days, ${Math.floor(minutes % 1440 / 60)} hours, ${minutes % 60} minutes until cutover` : 'Campaign window closed'
    } }
    update()
    window.setInterval(update, 60000)
  }

  const launcher = document.querySelector('[data-launcher]')
  if (launcher) {
    const dates = launcher.querySelectorAll('time[datetime] > bdi')
    if (dates.length) {
      const format = new Intl.DateTimeFormat(launcher.lang, { dateStyle: 'medium', timeStyle: 'long' })
      for (const date of dates) date.textContent = format.format(new Date(date.parentElement.dateTime))
    }
    const search = launcher.querySelector('[data-launcher-search]'), filter = launcher.querySelector('[data-launcher-filter]')
    const update = () => {
      const tiles = [...launcher.querySelectorAll('[data-launcher-tile]')]
      for (const tile of tiles) tile.hidden = !tile.dataset.name.includes(search.value.trim().toLowerCase()) || (filter.value === 'favorites' && tile.dataset.favorite !== 'true') || (filter.value === 'recent' && !Number(tile.dataset.recent))
      if (filter.value === 'recent') for (const tile of tiles.sort((a,b) => Number(b.dataset.recent)-Number(a.dataset.recent))) tile.parentNode.append(tile)
      launcher.querySelector('[data-launcher-empty]').hidden = tiles.some(tile => !tile.hidden)
    }
    search.addEventListener('input', update)
    filter.addEventListener('change', update)
    launcher.addEventListener('click', event => {
      const link = event.target.closest('[data-launcher-request]')
      if (link) { const select = document.querySelector('[data-access-request-create] select[name="appId"]'); if (select) {select.value=link.dataset.launcherRequest; select.dispatchEvent(new Event('change',{bubbles:true}))} }
    })
  }
  const search = document.querySelector('[data-people-search]')
  if (search) {
    const rows = Array.from(document.querySelectorAll('[data-person-row]'))
    const empty = document.querySelector('[data-search-empty]')
    const count = document.querySelector('[data-people-count]')
    const update = () => {
      const query = search.value.trim().toLocaleLowerCase()
      let visible = 0
      for (const row of rows) {
        const match = !query || row.dataset.search.includes(query)
        row.hidden = !match
        if (match) visible += 1
      }
      if (empty) empty.hidden = visible > 0
      if (count) count.textContent = query ? `${visible} ${visible === 1 ? 'match' : 'matches'}` : `${visible} ${visible === 1 ? 'person' : 'people'}`
    }
    search.addEventListener('input', update)
  }
})()
