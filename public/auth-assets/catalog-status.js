// The public catalog may be cached, and either page can stay open past expiry.
const statuses = document.querySelectorAll('[data-verification-expires-at]');
let timer;

function refreshCatalogStatuses() {
  clearTimeout(timer);
  const now = Date.now();
  let nextExpiry = Infinity;
  for (const status of statuses) {
    const expiry = Number(status.dataset.verificationExpiresAt);
    const label = now > expiry ? 'Stale' : 'Verified';
    const name = status.dataset.verificationName;
    const text = name ? `${name} · ${label}` : label;
    if (status.textContent !== text) status.textContent = text;
    if (now <= expiry) nextExpiry = Math.min(nextExpiry, expiry);
  }
  if (nextExpiry < Infinity) {
    timer = setTimeout(refreshCatalogStatuses, Math.min(nextExpiry - now + 1, 2_147_483_647));
  }
}

refreshCatalogStatuses();
window.addEventListener('pageshow', refreshCatalogStatuses);
