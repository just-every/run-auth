(async () => {
  const proof = location.hash.slice(1)
  history.replaceState(null, '', location.pathname)
  if (!/^[A-Za-z0-9_.-]{1,2048}$/.test(proof)) return
  const endpoint = document.getElementById('desktop-sso').action
  try {
    const response = await fetch(endpoint, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proof }),
    })
    if (!response.ok) return
    const { returnTo } = await response.json()
    const target = new URL(returnTo, location.origin)
    if (target.origin === location.origin) location.replace(target.href)
  } catch {
    // The page offers a path back to sign-in if the exchange is unavailable.
  }
})()
