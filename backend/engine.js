import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { detect, rules } from './detect.js'

const MAX_ALERTS = 2000
const MAX_ROWS = 500

export class Engine {
  constructor(mode, namespace, store) {
    this.mode = mode
    this.ns = namespace
    this.store = store
    this.samples = []
    this.alerts = []
    this.flows = []
    this.health = 'Loading'
    this.pending = []
    this.reviewing = new Set()
  }
  async load() {
    this.saved = await this.store.reviews(this.ns)
  }
  async ingest(batch) {
    const { ts, flows, dropped } = batch
    if (!Number.isSafeInteger(ts) || !Array.isArray(flows) || flows.length > 512)
      throw new Error('Invalid sensor batch')
    const sample = { ts, dropped, packets: 0, bytes: 0, flows: flows.length }
    for (const flow of flows) {
      sample.packets += flow.packets
      sample.bytes += flow.bytes
    }
    const alerts = detect(batch, this.ns)
    for (const alert of alerts) {
      const saved = this.saved.get(alert.id)
      alert.status = saved?.status ?? 'Open'
      alert.revision = saved?.revision ?? 0
    }
    this.pending.push({ key: this.ns + '-' + ts, sample, alerts })
    if (this.pending.length >= 80 || this.health === 'Running') await this.flush()
    this.samples.push(sample)
    while (this.samples.length && this.samples[0].ts <= ts - 3600) this.samples.shift()
    const prepend = (array, incoming, limit) => {
      array.unshift(...incoming)
      if (array.length > limit) array.length = limit
      while (array.length && array.at(-1).ts <= ts - 3600) array.pop()
    }
    prepend(this.alerts, alerts, MAX_ALERTS)
    prepend(
      this.flows,
      flows.map((f) => ({ ...f, ts })),
      MAX_ROWS
    )
  }
  async flush() {
    if (this.pending.length) await this.store.write(this.pending.splice(0))
  }
  async review(id, status, { revision, actor, reason }) {
    const alert = this.alerts.find((a) => a.id === id)
    if (!alert) return false
    if (this.reviewing.has(id) || alert.revision !== revision || alert.status === status) return 'stale'
    this.reviewing.add(id)
    try {
      const event = { actor, reason, from: alert.status, to: status, revision: revision + 1 }
      const saved = await this.store.review(this.ns, id, event)
      if (saved === false) return 'stale'
      alert.status = status
      alert.revision = event.revision
      return true
    } finally {
      this.reviewing.delete(id)
    }
  }
  snapshot() {
    return {
      mode: this.mode,
      health: this.health,
      storage: this.store.name,
      end: this.samples.at(-1)?.ts ?? Math.floor(Date.now() / 1000),
      alerts: this.alerts,
      samples: this.samples,
      flows: this.flows,
      rules,
      capped: this.alerts.length === MAX_ALERTS,
    }
  }
}

export function startSensor(engine, args, notify) {
  const py =
    process.env.QUELLHAWK_PYTHON ||
    process.env.GUARDIANNODE_PYTHON ||
    (existsSync('.venv/bin/python') ? '.venv/bin/python' : 'python3')
  const child = spawn(py, ['-u', '-m', 'sensor', ...args], { stdio: ['ignore', 'pipe', 'inherit'] })
  const exit = new Promise((resolve, reject) => {
    child.on('error', reject)
    child.on('close', (code) => resolve(code))
  })
  const done = (async () => {
    const reader = createInterface({ input: child.stdout, crlfDelay: Infinity })
    for await (const line of reader) {
      const { batch, ready } = JSON.parse(line)
      if (batch) await engine.ingest(batch)
      if (ready) {
        await engine.flush()
        engine.health = engine.mode === 'pcap' ? 'Complete' : 'Running'
      }
      if (engine.health !== 'Loading') notify()
    }
    if ((await exit) !== 0 || engine.health === 'Loading') throw new Error('Sensor could not finish')
    if (engine.mode !== 'pcap' && !args.includes('--once')) throw new Error('Sensor disconnected')
  })()
  return { child, done }
}
