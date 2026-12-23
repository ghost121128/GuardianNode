import { parseArgs } from 'node:util'
import { existsSync, statSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { makeAPI } from './api.js'
import { openStore } from './storage.js'
import { Engine, startSensor } from './engine.js'

const { values } = parseArgs({
  options: {
    pcap: { type: 'string' },
    interface: { type: 'string' },
    local: { type: 'string', multiple: true },
  },
})
if (values.pcap && values.interface) throw new Error('Choose one input.')
if (!existsSync('frontend/dist/index.html'))
  throw new Error('Build the frontend with npm run build first.')
const mode = values.pcap ? 'pcap' : values.interface ? 'live' : 'demo'
const args = values.pcap
  ? ['--pcap', resolve(values.pcap)]
  : values.interface
    ? ['--interface', values.interface]
    : []
for (const range of values.local || []) args.push('--local', range)
const scope = JSON.stringify([args, values.pcap && statSync(values.pcap).mtimeMs])
const ns = mode + '-' + createHash('sha256').update(scope).digest('hex').slice(0, 12)
// Retain existing deployment settings and review data across the rename.
const store = await openStore(
  process.env.QUELLHAWK_MONGO_URI ?? process.env.GUARDIANNODE_MONGO_URI,
  process.env.QUELLHAWK_DATA ?? process.env.GUARDIANNODE_DATA
)
const engine = new Engine(mode, ns, store)
await engine.load()
const api = makeAPI(engine, {
  onCode: (code) => console.log('QuellHawk • Next one-time sign-in code • ' + code),
})
const port = Number(process.env.PORT || 4317)
let sensor
let closing = false
api.server.on('error', async (err) => {
  console.error('Local API failed to start:', err.message)
  await store.close()
  process.exitCode = 1
})
api.server.listen(port, '127.0.0.1', () => {
  console.log(`QuellHawk • ${mode} • ${store.name} • http://127.0.0.1:${api.server.address().port}`)
  sensor = startSensor(engine, args, api.notify)
  sensor.done.catch((err) => {
    if (closing) return
    sensor.child.kill()
    engine.health = 'Stopped'
    api.notify()
    console.error('Sensor stopped:', err.message)
  })
})
async function shutdown() {
  if (closing) return
  closing = true
  sensor?.child.kill()
  await api.stop()
  await sensor?.done.catch(() => {})
  await store.close()
}
process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)
