export interface AuthBranding {
  name: string
  primaryColor: string
  styles: string
  tagline?: string
  signInDescription?: string
}

export const defaultBranding: Required<AuthBranding>
export function brandingFor(organizationId?: string): AuthBranding
export const brandingStylesheetPath: string
export const authBrandingStylesheetPath: string
export function brandingStylesheet(branding: AuthBranding): string
