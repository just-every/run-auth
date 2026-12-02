export interface CatalogRecipe {
  id: string; name: string; protocols: string[]; inputs: Array<{ name: string; label: string; example?: string; kind?: string }>
  provisioning: { kind: string; api: string; credential: string | null; groups: boolean; status: string | null }
  edition: string; permissions: string; roles: string; attributes: string; testUser: string; rotation: string; limits: string
  verifiedAt: number | null; verificationExpiresAt: number | null
  verificationStatus: 'Unverified' | 'Stale' | 'Verified'; verification: string
}

export function catalog(now?: number): CatalogRecipe[]
