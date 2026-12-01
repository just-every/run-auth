import branding from '../branding.json' with {type:'json'};

export const defaultBranding = { name: 'Auth', primaryColor: '#14536E', tagline: 'Identity for your business', signInDescription: '', styles: '' }
const accent = typeof branding.primaryColor === 'string' ? branding.primaryColor.toUpperCase() : ''
const installation = {
  name: typeof branding.name === 'string' ? branding.name.replace(/\s+/g, ' ').trim() || defaultBranding.name : defaultBranding.name,
  tagline: typeof branding.tagline === 'string' ? branding.tagline : defaultBranding.tagline,
  primaryColor: /^#[0-9A-F]{6}$/.test(accent) ? accent : defaultBranding.primaryColor,
  signInDescription: typeof branding.signInDescription === 'string' && branding.signInDescription ? branding.signInDescription : typeof branding.signInMessage === 'string' ? branding.signInMessage : '',
  // Keep the seed's existing palette unless the installation chooses a colour.
  styles: /^#[0-9A-F]{6}$/.test(accent) && accent !== '#14536E' ? buttonStyles(accent) : '',
}

export const brandingFor = (organizationId = 'root') => !organizationId || organizationId === 'root' ? installation : defaultBranding

function buttonStyles(color) {
  const [red, green, blue] = [1, 3, 5].map(offset => {
    const channel = parseInt(color.slice(offset, offset + 2), 16) / 255
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  })
  const luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue
  const light = luminance > 0.179
  const foreground = light ? '#000000' : '#FFFFFF'
  const hover = `color-mix(in srgb, ${color} 86%, ${light ? '#FFFFFF' : '#000000'})`
  return `:root{--auth-brand-color:${color};--auth-brand-text:${foreground};--auth-brand-hover:${hover}}`
}

export const brandingStylesheetPath = '/brand/palette.css'
export const authBrandingStylesheetPath = '/auth/branding.css'
export const brandingStylesheet = brand => brand === installation
  ? `<link rel="stylesheet" href="${brandingStylesheetPath}">` : ''
