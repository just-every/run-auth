import {authSite} from './issuer.js'

const results = {
  launcher_access_unavailable: 'This sign-in page has no app you can access through Auth.',
  swa_credential_required: 'Save your sign-in in Auth, then try again.',
  sign_in_required: 'Sign in to your Auth site and open My account.',
  factor_step_up_required: 'Confirm your sign-in method in Auth, then try again.',
}

async function fillTab(tabId) {
  const {issuer} = await chrome.storage.local.get('issuer')
  if (!issuer) return 'Connect your Auth site first.'
  const site = authSite(issuer)
  const [target] = await chrome.scripting.executeScript({
    target: {tabId},
    func: () => location.href,
  })
  const pageUrl = target.result
  if (typeof pageUrl !== 'string' || !/^https?:\/\//.test(pageUrl) || !target.documentId) {
    return results.launcher_access_unavailable
  }

  const account = issuer + '/app'
  const tabs = await chrome.tabs.query({url: site.permission})
  const authTab = tabs.find(tab => tab.id !== tabId && tab.url?.split(/[?#]/, 1)[0] === account)
  if (!authTab) return 'Open My account on your connected Auth site and leave it open.'

  const [{result}] = await chrome.scripting.executeScript({
    target: {tabId: authTab.id},
    args: [account, issuer + '/api/auth/launcher/swa/fill', pageUrl],
    func: async (account, endpoint, pageUrl) => {
      if (location.origin + location.pathname !== account) return {error: 'sign_in_required'}
      const response = await fetch(endpoint, {
        method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: {'content-type': 'application/json'}, body: JSON.stringify({pageUrl}),
      })
      if (response.status === 401) return {error: 'sign_in_required'}
      return response.json()
    },
  })
  if (result?.error) return results[result.error] || results.launcher_access_unavailable
  if (result?.pageUrl !== pageUrl) return results.launcher_access_unavailable

  // Chrome pins the injection to the document we inspected. The script also
  // checks the URL in case that same document changed it during the request.
  const [filled] = await chrome.scripting.executeScript({
    target: {tabId, documentIds: [target.documentId]},
    args: [result],
    func: ({pageUrl, usernameSelector, passwordSelector, username, password}) => {
      if (location.href !== pageUrl || window.top !== window.self) return false
      let users, passwords
      try {
        users = document.querySelectorAll(usernameSelector)
        passwords = document.querySelectorAll(passwordSelector)
      } catch { return false }
      if (users.length !== 1 || passwords.length !== 1) return false
      const [user] = users, [pass] = passwords
      if (!(user instanceof HTMLInputElement) || !(pass instanceof HTMLInputElement) ||
          !['text', 'email', 'tel'].includes(user.type) || pass.type !== 'password' ||
          [user, pass].some(field => field.matches(':disabled, [readonly]'))) return false
      const form = user.form
      const canSubmit = () => {
        if (!form || !form.isConnected || user.form !== form || pass.form !== form ||
            location.href !== pageUrl || form.method !== 'post') return false
        const action = new URL(form.action)
        const target = form.getAttribute('target') || document.querySelector('base[target]')?.getAttribute('target')
        return action.protocol === location.protocol && action.origin === location.origin &&
          !action.username && !action.password && (!target || target.toLowerCase() === '_self')
      }
      if (!canSubmit()) return false

      const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
      const previous = [user.value, pass.value]
      setValue.call(user, username)
      setValue.call(pass, password)
      for (const field of [user, pass]) field.dispatchEvent(new Event('input', {bubbles: true}))
      if (!canSubmit()) {
        setValue.call(user, previous[0])
        setValue.call(pass, previous[1])
        return false
      }
      HTMLFormElement.prototype.requestSubmit.call(form)
      return true
    },
  })
  return filled.result ? 'Sign-in submitted.' : 'Could not fill the configured sign-in form.'
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.url !== chrome.runtime.getURL('popup.html') ||
      message?.action !== 'fill' || !Number.isInteger(message.tabId)) return false
  fillTab(message.tabId).then(message => respond({message}), () => {
    respond({message: 'Could not sign in on this page. Reopen the app and try again.'})
  })
  return true
})
