// The public catalog is static. Recheck any build-time Verified label on opening it.
for (const status of document.querySelectorAll('[data-verification-expires-at]')) {
  if (Date.now() > Number(status.dataset.verificationExpiresAt)) status.textContent = 'Stale';
}
