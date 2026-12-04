import assert from 'node:assert/strict'
import {randomUUID, webcrypto} from 'node:crypto'
import {mkdtemp, readFile, readdir, rm, symlink} from 'node:fs/promises'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {productionPlan, projectMiniflare} from '@runeditrun/rer/internal/onboarding/production-options.mjs'
import {createPortability, readArchive} from '@runeditrun/rer/modules/portability'
import {POLICY} from '../../scripts/installer/transfer.mjs'
import {seconds, signJws} from '../../src/modules/agent-door/conformance/crypto.mjs'

const root = fileURLToPath(new URL('../../', import.meta.url))
const migration = '0095_auth_agent_door_refresh.sql'
const {unstable_splitSqlQuery: split} = createRequire(import.meta.url)('wrangler')
const origin = 'https://auth-relay-review.example'
const past = 'past-business', current = 'current-business'
const at = '2026-12-04T00:00:00.000Z'
const evidence = JSON.stringify({
  document: {rules: []}, usage: {}, classes: [], result: 'review', rules: [],
  fixture: 'legacy-private-evidence',
})

async function apply(db, names) {
  for (const name of names) {
    const sql = await readFile(join(root, 'migrations/core', name), 'utf8')
    await db.batch(split(sql).map(statement => db.prepare(statement)))
  }
}

async function archiveExcludesRelay(db) {
  const {exports} = await createPortability({db, policy: POLICY})
  const id = await exports.create()
  while ((await exports.advance(id, {maxParts: 16})).phase === 'building') {}
  for await (const record of readArchive(await exports.download(id))) {
    if (record.kind === 'manifest') {
      const tables = record.tables.map(table => table.name)
      assert.ok(tables.includes('agent_door_retired_refs'), 'the real archive retains portable retirement markers')
      for (const name of ['agent_door_audit', 'agent_door_relay', 'agent_door_state', 'agent_door_approvals']) {
        assert.ok(!tables.includes(name), name + ' stays installation-local')
      }
    }
    const data = JSON.stringify(record)
    assert.ok(!data.includes('legacy-private-evidence') && !data.includes('past-audit') && !data.includes('current-live'), 'the archive carries neither private evidence nor relay membership')
  }
}

// Start the emitted Worker on a disposable D1, applying the complete prior
// schema before recording either Business's audit and advancing the migration.
export async function checkRelayUpgrade() {
  const directory = await mkdtemp(join(tmpdir(), 'auth-relay-upgrade-'))
  let runtime
  try {
    for (const path of ['dist', 'node_modules']) await symlink(join(root, path), join(directory, path), 'dir')
    const {Miniflare, convertV4MiniflareOptions} = await projectMiniflare(directory)
    const plan = await productionPlan(directory, origin, 0)
    const signer = await webcrypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign', 'verify'])
    const issuer = 'https://relay-signer.example', installationId = randomUUID(), kid = randomUUID()
    const publicKey = await webcrypto.subtle.exportKey('jwk', signer.publicKey)
    Object.assign(plan.workers[0].bindings, {
      RER_OWNER_CLAIM_ISSUER: issuer,
      RER_OWNER_CLAIM_INSTALLATION_ID: installationId,
      RER_OWNER_CLAIM_APP_ORIGIN: origin,
      RER_OWNER_CLAIM_PUBLIC_KEYS: JSON.stringify({[kid]: publicKey}),
    })
    runtime = new Miniflare(convertV4MiniflareOptions(plan))
    const db = await runtime.getD1Database('DB')
    const names = (await readdir(join(root, 'migrations/core'))).filter(name => name.endsWith('.sql')).sort()
    const start = names.indexOf(migration)
    assert.ok(start > 0)
    await apply(db, names.slice(0, start))
    const pair = business => db.prepare(`INSERT INTO agent_door_state(id,envelope) VALUES(1,?)
      ON CONFLICT(id) DO UPDATE SET envelope=excluded.envelope`).bind(JSON.stringify({business})).run()
    const audit = (id, fields = {}, proof = null) => db.prepare(`INSERT INTO agent_door_audit(id,at,agent,classes,row,evidence)
      VALUES(?,?,?,'[]',?,?) ON CONFLICT(id) DO UPDATE SET row=excluded.row,evidence=excluded.evidence`)
      .bind(id, at, 'fixture-agent', JSON.stringify({id, at, door: 'mcp', consent: 'fixture-consent', agent: {id: 'fixture-agent'},
        tool: 'auth.groups.inspect', classes: [], decision: 'review', outcome: 'done', ...fields}), proof).run()
    const readAudits = async () => (await db.prepare('SELECT * FROM agent_door_audit ORDER BY sequence').all()).results
    const readFeed = async business => {
      const iat = seconds()
      const pull = await signJws(signer.privateKey, kid, 'rer-agent-decisions+jwt', {
        v: 1, iss: issuer, aud: origin, sub: installationId, business, after: 0, limit: 200, iat, exp: iat + 60, jti: randomUUID(),
      })
      return runtime.dispatchFetch(origin + '/api/rer/agent-decisions', {
        method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({pull}),
      })
    }
    const visible = async business => {
      const result = await readFeed(business)
      assert.equal(result.status, 200)
      return (await result.json()).decisions.map(row => row.id)
    }

    await db.prepare('INSERT INTO bs_settings(singleton,stopped) VALUES(1,0)').run()
    await pair(past)
    await audit('past-audit', {outcome: 'pending'}, evidence)
    const saved = JSON.stringify({decision_id: 'past-audit'})
    await db.prepare("INSERT INTO agent_door_approvals(id,state,saved) VALUES('legacy-approval','pending',?)").bind(saved).run()
    await pair(current)
    await audit('current-legacy-audit', {}, evidence)
    const before = await readAudits()
    await apply(db, names.slice(start))
    assert.deepEqual(await readAudits(), before, 'upgrade preserves every audit and its evidence')
    assert.deepEqual(await visible(current), [], 'the current pairing establishes no legacy memberships')

    assert.deepEqual(await db.prepare("SELECT state,saved FROM agent_door_approvals WHERE id='legacy-approval'").first(),
      {state: 'pending', saved}, 'upgrade preserves the linked approval')
    await db.prepare("UPDATE agent_door_approvals SET state='executed' WHERE id='legacy-approval'").run()
    await audit('past-audit', {outcome: 'done'}, evidence)
    await audit('legacy-execution', {decision_id: 'past-audit'})
    await audit('legacy-replay', {replay_of: 'past-audit'})
    await audit('current-live')
    await audit('current-replay', {replay_of: 'current-live'})
    assert.deepEqual(await visible(current), ['current-live', 'current-replay'])
    assert.equal((await readFeed(past)).status, 404, 'a signed pull for the inactive pairing is refused')

    await pair(past)
    await audit('past-live')
    await audit('current-live', {resources: [origin + '/groups/current']})
    await audit('current-execution', {decision_id: 'current-live'})
    await audit('foreign-replay', {replay_of: 'current-live'})
    assert.deepEqual(await visible(past), ['past-live'], 'changing the pairing cannot transfer existing ownership')
    assert.equal((await readFeed(current)).status, 404)
    await pair(current)
    assert.deepEqual(await visible(current), ['current-replay', 'current-live', 'current-execution'])
    await archiveExcludesRelay(db)
    assert.equal((await readAudits()).filter(row => row.evidence === evidence).length, 2)
  } finally {
    try { await runtime?.dispose() } finally { await rm(directory, {recursive: true, force: true}) }
  }
}
