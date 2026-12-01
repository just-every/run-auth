import { brandingFor, defaultBranding } from '../auth/branding.mjs'
import { ink } from '../base/theme-frame.js'

const accent = brandingFor('root').primaryColor
// Keep the edition's existing light and dark palettes for the Auth default.
export const brandingCss = /^#[0-9a-f]{6}$/i.test(accent) && accent.toLowerCase() !== defaultBranding.primaryColor.toLowerCase()
  ? `.primary-button, .inline-form button, .signin-card form .primary-button {
  background: ${accent};
  color: ${ink(accent)};
}
.primary-button:hover, .inline-form button:hover, .signin-card form .primary-button:hover {
  background: color-mix(in srgb, ${accent} 90%, ${ink(accent) === '#ffffff' ? '#000000' : '#ffffff'});
}`
  : ''
