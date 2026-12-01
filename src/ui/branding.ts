import branding from '../branding.json'
import { ink } from '../base/theme-frame.js'

export const brandingStylesheetPath = '/brand/palette.css'
export const brandingStylesheet = `<link rel="stylesheet" href="${brandingStylesheetPath}">`

const accent = branding.primaryColor
// Keep the edition's existing light and dark palettes for the Auth default.
export const brandingCss = /^#[0-9a-f]{6}$/i.test(accent) && accent.toLowerCase() !== '#14536e'
  ? `.primary-button, .inline-form button, .signin-card form .primary-button, .signin-card form button {
  background: ${accent};
  color: ${ink(accent)};
}
.primary-button:hover, .inline-form button:hover, .signin-card form button:hover {
  background: color-mix(in srgb, ${accent} 90%, ${ink(accent) === '#ffffff' ? '#000000' : '#ffffff'});
}`
  : ''
