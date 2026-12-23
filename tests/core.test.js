import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { WebSocket } from 'ws'
import { detect } from '../backend/detect.js'
import { Engine, startSensor } from '../backend/engine.js'
import { openStore } from '../backend/storage.js'
import { makeAPI } from '../backend/api.js'
import { windowData, locations } from '../shared/metrics.js'

const flow = {
  src: '198.51.100.1',
  dst: '10.0.0.9',
  port: 443,
  direction: 'Inbound',
  protocol: 'TCP',
  packets: 1,
  bytes: 64,
}
const batch = (ts, flows) => ({ ts, flows, dropped: 0 })
const fixture = batch(
  1000,
  [22, 21, 3306, 443].map((port) => ({ ...flow, port }))
)
const memory = { name: 'RAM', reviews: () => new Map(), review: () => {}, write: () => {} }

test('service matches use transport and direction', () => {
  assert.deepEqual(
    detect(fixture, 't').map((a) => a.severity),
    ['High', 'Medium', 'Critical']
  )
  assert.equal(
    detect(
      batch(10, [
        { ...flow, port: 22, direction: 'Internal' },
        { ...flow, port: 22, protocol: 'UDP' },
      ]),
      't'
    ).length,
    0
  )
})

test('unique ports are counted per pair within a batch', () => {
  const ports = Array.from({ length: 12 }, (_, i) => ({ ...flow, port: 8000 + i }))
  assert.equal(detect(batch(5, ports), 't')[0].rule, 'GN-101')
  ports[11].src = '192.0.2.22'
  assert.equal(detect(batch(5, [...ports, ...ports]), 't').length, 0)
})

test('egress thresholds include the boundary and ignore ordinary traffic', () => {
  const out = { ...flow, direction: 'Outbound', protocol: 'UDP', port: 53 }
  assert.deepEqual(detect(batch(5, [{ ...out, packets: 299, bytes: 25 * 1024 ** 2 - 1 }]), 't'), [])
  assert.deepEqual(
    detect(
      batch(5, [
        { ...out, packets: 300 },
        { ...out, bytes: 25 * 1024 ** 2 },
      ]),
      't'
    ).map((a) => a.rule),
    ['GN-104', 'GN-106']
  )
})

test('timeline and totals agree on exclusive start and inclusive end', () => {
  const alerts = [0, 1, 10, 11, 299, 300].map((ts) => ({
    ts,
    severity: 'High',
    src: '10.0.0.1',
    name: 'Test',
  }))
  const view = windowData({ end: 300, alerts, samples: [], flows: [] }, 5)
  assert.equal(view.totals.Total, 5)
  assert.equal(view.series[0].High, 2)
  assert.equal(view.series[29].High, 2)
  assert.equal(
    view.series.reduce((a, b) => a + b.Total, 0),
    5
  )
  assert.deepEqual(locations('live', [flow]), [])
  assert.deepEqual(locations('pcap', [flow]), [])
})

test('sensor demo reaches the engine and all views reconcile', async () => {
  const engine = new Engine('demo', 'test', memory)
  await engine.load()
  await startSensor(engine, ['--once'], () => {}).done
  const data = engine.snapshot()
  assert.equal(data.samples.length, 720)
  assert.equal(data.flows.length, 500)
  assert.ok(data.alerts.length > 0)
  assert.ok(locations(data.mode, data.alerts).length > 0)
  for (const range of [5, 15, 30, 60]) {
    const { totals, series, alerts } = windowData(data, range)
    assert.equal(totals.Total, alerts.length)
    assert.equal(totals.Total, totals.Critical + totals.Medium + totals.High)
    assert.equal(
      totals.Total,
      series.reduce((t, b) => t + b.Total, 0)
    )
  }
})

test('input and output limits retain the newest records', async () => {
  const e = new Engine('live', 'test', memory)
  await e.load()
  await assert.rejects(e.ingest(batch(5, Array(513).fill(flow))))
  for (let i = 0; i < 5; i++) await e.ingest(batch(i * 5, Array(500).fill({ ...flow, port: 22 })))
  assert.equal(e.snapshot().alerts.length, 2000)
  assert.equal(e.snapshot().capped, true)
  await e.ingest(batch(3620, []))
  assert.equal(e.snapshot().alerts.length, 0)
  assert.equal(e.snapshot().flows.length, 0)
})

async function roundTrip(uri, folder) {
  const ns = 'test-' + Date.now()
  const store = await openStore(uri, folder)
  try {
    const e = new Engine('demo', ns, store)
    await e.load()
    await e.ingest(fixture)
    await e.flush()
    await e.review(e.alerts[0].id, 'Reviewed', { revision: 0, actor: 'test', reason: 'Checked' })
  } finally {
    await store.close()
  }
  const next = await openStore(uri, folder)
  try {
    const resumed = new Engine('demo', ns, next)
    await resumed.load()
    await resumed.ingest(fixture)
    await resumed.flush()
    assert.equal(resumed.alerts[0].status, 'Reviewed')
    assert.equal(resumed.alerts[0].revision, 1)
    assert.equal(resumed.alerts[1].status, 'Open')
    assert.equal((await next.reviews('another-run')).size, 0)
  } finally {
    await next.close()
  }
}

test('SQLite keeps reviews across replays', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'gn-db-'))
  try {
    await roundTrip(undefined, dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
if (process.env.TEST_MONGO_URI)
  test('MongoDB keeps reviews across replays', () => roundTrip(process.env.TEST_MONGO_URI))

test('REST views, status validation, origin guard and socket update', async () => {
  const engine = new Engine('demo', 'test', memory)
  await engine.load()
  await engine.ingest(fixture)
  let code
  const api = makeAPI(engine, { onCode: (next) => { code = next } })
  api.server.listen(0, '127.0.0.1')
  await once(api.server, 'listening')
  const base = 'http://127.0.0.1:' + api.server.address().port
  const post = (path, body, cookie = '') => fetch(base + '/api/' + path, {
    method: 'POST',
    headers: { Origin: base, 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify(body),
  })
  const stream = base.replace('http', 'ws') + '/stream'
  let socket
  try {
    assert.equal(await (await fetch(base + '/ready')).text(), 'QuellHawk')
    for (const route of ['session', 'snapshot', 'health', 'stats', 'threat-feed'])
      assert.equal((await fetch(base + '/api/' + route)).status, 401)
    const denied = new WebSocket(stream, { origin: base })
    await once(denied, 'error', { signal: AbortSignal.timeout(2000) })
    assert.equal((await post('login', { code: 'invalid' })).status, 401)
    const first = code
    const login = await post('login', { code: first })
    assert.equal(login.status, 200)
    assert.equal((await post('login', { code: first })).status, 401)
    const cookie = login.headers.get('set-cookie').split(';')[0]
    const get = (name) => fetch(base + '/api/' + name, { headers: { Cookie: cookie } })
    socket = new WebSocket(stream, { origin: base, headers: { Cookie: cookie } })
    await once(socket, 'open')
    assert.equal((await (await get('stats')).json()).Total, 3)
    assert.equal((await (await get('ai-insights')).json()).source, 'rules')
    for (const route of ['health', 'attack-map', 'analytics', 'snapshot', 'threat-feed'])
      assert.equal((await get(route)).status, 200)
    assert.equal((await get('stats?minutes=0')).status, 400)
    const review = (id, status, origin = base, reason = 'Checked') =>
      fetch(base + '/api/alerts/' + id, {
        method: 'PATCH',
        body: JSON.stringify({ status, revision: 0, reason }),
        headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' },
      })
    const id = engine.alerts[0].id
    assert.equal((await review(id, 'Reviewed', 'https://example.org')).status, 403)
    assert.equal((await review(id, 'Bad')).status, 400)
    assert.equal((await review(id, 'Reviewed', base, '  ')).status, 400)
    assert.equal(engine.alerts[0].revision, 0)
    assert.equal((await review('missing', 'Reviewed')).status, 404)
    const signal = once(socket, 'message', { signal: AbortSignal.timeout(3000) })
    assert.equal((await review(id, 'Reviewed')).status, 200)
    assert.equal(String((await signal)[0]), 'refresh')
    assert.equal((await (await get('threat-feed')).json())[0].status, 'Reviewed')
    assert.equal((await review(id, 'Open')).status, 409)
    const closed = once(socket, 'close', { signal: AbortSignal.timeout(2000) })
    assert.equal((await post('logout', {}, cookie)).status, 204)
    assert.equal((await closed)[0], 4001)
    assert.equal((await get('snapshot')).status, 401)
    assert.equal((await review(id, 'Reviewed')).status, 401)
  } finally {
    socket?.terminate()
    await api.stop()
  }
})


test('expired sign-in cannot read samples', async () => {
  let code
  const api = makeAPI(new Engine('demo', 'expiry', memory), {
    lifetime: 40, onCode: next => { code = next },
  })
  api.server.listen(0, '127.0.0.1')
  await once(api.server, 'listening')
  try {
    const base = 'http://127.0.0.1:' + api.server.address().port
    const login = await fetch(base + '/api/login', {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    })
    assert.equal(login.status, 200)
    const cookie = login.headers.get('set-cookie').split(';')[0]
    await new Promise(resolve => setTimeout(resolve, 65))
    const response = await fetch(base + '/api/snapshot', { headers: { Cookie: cookie } })
    assert.equal(response.status, 401)
  } finally {
    await api.stop()
  }
})

test('duplicate review cannot overwrite the original reason', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'gn-event-'))
  const { DatabaseSync } = await import('node:sqlite')
  const store = await openStore(undefined, dir)
  const db = new DatabaseSync(path.join(dir, 'guardian.sqlite'), { readOnly: true })
  try {
    const event = { actor: 'local-analyst', revision: 1, from: 'Open', to: 'Reviewed', reason: 'Validated' }
    assert.equal(store.review('demo', 'alert-id', event), true)
    assert.equal(store.review('demo', 'alert-id', { ...event, reason: 'Duplicate' }), false)
    const history = db.prepare('SELECT reason, revision FROM review_events').all()
    assert.equal(history.length, 1)
    assert.equal(history[0].reason, 'Validated')
    assert.equal(history[0].revision, 1)
  } finally {
    db.close()
    await store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
