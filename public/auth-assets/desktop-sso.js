(() => {
  const proof = location.hash.slice(1)
  history.replaceState(null, '', location.pathname)
  if (!/^[A-Za-z0-9_.-]{1,2048}$/.test(proof)) return
  const form = document.getElementById('desktop-sso')
  form.elements.namedItem('proof').value = proof
  form.submit()
})()
