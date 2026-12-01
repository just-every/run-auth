export function authSite(value) {
  const url = new URL(value)
  const local = /^(?:localhost|.*\.localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(url.hostname)
  const path = /^(\/org\/[a-f0-9]{32})?(?:\/app(?:\/account)?)?\/?$/.exec(url.pathname)
  if (!path || url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (local && url.protocol === 'http:'))) {
    throw new Error('Enter the address of your Auth site or its My account page.')
  }
  return { issuer: url.origin + (path[1] || ''), permission: `${url.protocol}//${url.hostname}/*` }
}
