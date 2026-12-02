import type { FirstRunContent } from '@runeditrun/rer/modules/first-run'
import type { Bindings } from './auth.server'
import { baseFirstRun } from './base/setup-state'
import { brandingFor } from './auth/branding.mjs'

export async function applyFirstRun({ DB }: Bindings, content: FirstRunContent): Promise<void> {
  const email = typeof content.email === 'string' && content.email.length <= 254 && /^[a-z0-9.!+_%\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+$/i.test(content.email)
    ? content.email : null
  // Both writes share a transaction. Concurrent starts and later setup runs
  // leave the first saved setting and its installer receipt in place.
  await DB.batch([
    DB.prepare(`INSERT INTO auth_activity(actor_id,event,created_at)
      SELECT 'installer','installation_sign_in_configured',?
      WHERE NOT EXISTS (SELECT 1 FROM auth_installation_sign_in WHERE singleton=1)`).bind(Date.now()),
    DB.prepare('INSERT INTO auth_installation_sign_in(singleton,email) VALUES (1,?) ON CONFLICT(singleton) DO NOTHING')
      .bind(email),
  ])
}

export async function installationSignIn(env: Bindings) {
  if (env.RER_DEMO === '1' || env.AUTH_ORGANIZATION_ID) return undefined
  const row = await env.DB.prepare(`SELECT s.email FROM auth_installation_sign_in s
    JOIN oa_bootstrap b ON b.singleton=1
    JOIN oa_operators p ON p.id=b.claim_id AND p.role='owner' AND p.status='active'
    WHERE s.singleton=1`).first<{ email: string | null }>()
  if (!row) return undefined
  return { name: brandingFor().name, email: row.email ?? undefined }
}

export const installationClaimed = (env: Bindings) => async (db: D1Database) =>
  await baseFirstRun(db) || Boolean(await installationSignIn(env))
