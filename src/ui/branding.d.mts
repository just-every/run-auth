export interface Branding {
  name: string
  tagline: string
  signInMessage?: string
  styles: string
}

export const defaultBranding: Branding
export function brandingFor(organizationId?: string): Branding
