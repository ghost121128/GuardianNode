import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  distributionShares,
  localEndpoints,
  locations,
  observedAssets,
  sourceCity,
} from '../shared/metrics.js'

const incoming = {
  direction: 'Inbound',
  src: '198.51.100.27',
  dst: '10.0.0.1',
  ts: 36,
  severity: 'Critical',
  status: 'Open',
}
const outgoing = {
  direction: 'Outbound',
  src: '10.0.0.1',
  dst: '198.51.100.27',
  ts: 32,
  severity: 'High',
  status: 'Open',
}
test('dashboard counts only local assets and separates reviewed evidence', () => {
  const second = { ...incoming, dst: '10.0.0.2', ts: 31, status: 'Reviewed' }
  const rows = observedAssets(
    [incoming, { ...incoming, dst: '10.0.0.9', ts: 30 }],
    [incoming, outgoing, second]
  )
  assert.deepEqual(rows, [
    { ip: '10.0.0.1', last: 36, count: 2, critical: 1, open: 2 },
    { ip: '10.0.0.2', last: 31, count: 1, critical: 0, open: 0 },
    { ip: '10.0.0.9', last: 30, count: 0, critical: 0, open: 0 },
  ])
  assert.deepEqual(localEndpoints({ ...incoming, direction: 'Transit' }), [])
  assert.deepEqual(localEndpoints({ ...incoming, direction: 'Internal', src: incoming.dst }), [
    incoming.dst,
  ])
})
test('clickable locations match the same demo alerts as the map', () => {
  const alerts = [
    incoming,
    outgoing,
    { ...incoming, src: '198.51.100.2' },
    { ...incoming, src: '198.51.100.36' },
  ]
  const pins = locations('demo', alerts)
  assert.equal(pins.length, 2)
  for (const place of pins)
    assert.equal(place.count, alerts.filter((a) => sourceCity('demo', a.src) === place.city).length)
  assert.equal(sourceCity('pcap', incoming.src), undefined)
  assert.equal(sourceCity('live', incoming.src), undefined)
  assert.equal(sourceCity('demo', outgoing.src), undefined)
})
test('rounded distribution labels sum to 100 with deterministic ties', () => {
  assert.deepEqual(distributionShares([]), [])
  assert.deepEqual(distributionShares([0, 0]), [0, 0])
  assert.deepEqual(distributionShares([1, 1, 1]), [34, 33, 33])
  for (const input of [[18, 23, 24, 1, 31, 9], [100, 34, 25, 96, 5], [7], [35, 45, 20]]) {
    assert.equal(
      distributionShares(input).reduce((sum, val) => sum + val, 0),
      100
    )
  }
})
