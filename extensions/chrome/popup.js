import {authSite} from './issuer.js'

const field = document.querySelector('#issuer')
const fill = document.querySelector('#fill')
const status = document.querySelector('#status')
const [tab] = await chrome.tabs.query({active: true, currentWindow: true})
let {issuer} = await chrome.storage.local.get('issuer')
if (issuer) {
  field.value = issuer
  fill.hidden = false
} else if (tab?.url) {
  try { field.value = authSite(tab.url).issuer } catch { /* The current tab is not an Auth account page. */ }
}

document.querySelector('form').addEventListener('submit', async event => {
  event.preventDefault()
  try {
    const site = authSite(field.value)
    if (!await chrome.permissions.request({origins: [site.permission]})) {
      status.textContent = 'Allow access to your Auth site to connect it.'
      return
    }
    const previous = issuer && authSite(issuer).permission
    await chrome.storage.local.set({issuer: site.issuer})
    issuer = field.value = site.issuer
    if (previous && previous !== site.permission) await chrome.permissions.remove({origins: [previous]})
    fill.hidden = false
    status.textContent = 'Connected. Keep your Auth account tab open while signing in to an app.'
  } catch {
    status.textContent = 'Enter the address of your Auth site or its My account page.'
  }
})

fill.addEventListener('click', async () => {
  fill.disabled = true
  status.textContent = 'Checking app access…'
  try {
    const reply = await chrome.runtime.sendMessage({action: 'fill', tabId: tab?.id})
    status.textContent = reply.message
  } catch {
    status.textContent = 'Could not sign in. Reopen the extension and try again.'
  } finally {
    fill.disabled = false
  }
})
