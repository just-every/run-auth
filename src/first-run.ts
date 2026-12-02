import type { FirstRunContent } from '@runeditrun/rer/modules/first-run'
import type { Bindings } from './auth.server'
import { baseFirstRun } from './base/setup-state'
import branding from './branding.json'

const setting = 'installation_sign_in'

export async function applyFirstRun({ DB }: Bindings, content: FirstRunContent): Promise<void> {
  const email = typeof content.email === 'string' && /^[a-z0-9.!+_%\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+$/i.test(content.email)
    ? content.email : undefined
  // Both writes share a transaction. Concurrent starts and later setup runs
  // leave the first saved setting and its installer receipt in place.
  await DB.batch([
    DB.prepare(`INSERT INTO auth_activity(actor_id,event,created_at)
      SELECT 'installer','installation_sign_in_configured',?
      WHERE NOT EXISTS (SELECT 1 FROM auth_settings WHERE key=?)`).bind(Date.now(), setting),
    DB.prepare('INSERT INTO auth_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING')
      .bind(setting, JSON.stringify({ email })),
  ])
}

export async function installationSignIn(env: Bindings) {
  if (env.RER_DEMO === '1' || env.AUTH_ORGANIZATION_ID) return undefined
  const row = await env.DB.prepare(`SELECT s.value FROM auth_settings s
    JOIN oa_bootstrap b ON b.singleton=1
    JOIN oa_operators p ON p.id=b.claim_id AND p.role='owner' AND p.status='active'
    WHERE s.key=?`).bind(setting).first<{ value: string }>()
  if (!row) return undefined
  const { email } = JSON.parse(row.value) as { email?: string }
  return { name: branding.name, email }
}

export const installationClaimed = (env: Bindings) => async (db: D1Database) =>
  await baseFirstRun(db) || Boolean(await installationSignIn(env))
