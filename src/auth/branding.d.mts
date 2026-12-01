export interface AuthBranding {
  name: string
  primaryColor: string
  tagline?: string
  signInDescription?: string
}

export const defaultBranding: Required<AuthBranding>
export function brandingFor(organizationId?: string): AuthBranding
export const brandingStylesheetPath: string
export function brandingStylesheet(branding: AuthBranding): string
