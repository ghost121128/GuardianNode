import test from 'node:test'
import assert from 'node:assert/strict'
import { rules } from '../backend/detect.js'
import { examples, parseCommand, pendingReviewValid, runCommand } from '../frontend/src/commands.ts'
import { filterAlerts } from '../frontend/src/filter.ts'
import { windowData } from '../shared/metrics.js'

const fixture = {
  mode: 'demo', end: 3600, samples: [], flows: [], rules,
  alerts: rules.map((rule, index) => ({
    rule: rule.id, id: 'test-' + index, status: 'Open', revision: 0,
    ts: 3600 - 200 * index, src: '198.51.100.' + (index % 2 ? 27 : 2),
    name: rule.name, severity: rule.severity, dst: '10.0.0.1',
  })),
}
const run = (query, minutes = 60) => runCommand(query, fixture, minutes)
for (const [command, phrase] of examples) {
  test(command + ' matches “' + phrase + '”', () => {
    const intent = parseCommand(command, 60)
    assert.notEqual(intent.kind, 'error')
    assert.deepEqual(intent, parseCommand(phrase, 60))
    assert.deepEqual(run(command), run(phrase))
  })
}

test('exact range, source and status use the same records as the dashboard', () => {
  for (const minutes of [5, 15, 30, 60]) {
    for (const [text, filters] of [
      ['critical open', { severity: 'Critical', status: 'Open' }],
      ['medium', { severity: 'Medium' }], ['reviewed', { status: 'Reviewed' }],
      ['high from 198.51.100.27', { source: '198.51.100.27', severity: 'High' }],
    ]) {
      const reply = run('/alerts ' + text + ' ' + minutes + 'm')
      const records = filterAlerts(windowData(fixture, minutes).alerts, fixture.mode, filters)
      assert.deepEqual(reply.filters, filters)
      assert.equal(reply.minutes, minutes)
      assert.equal(reply.count, records.length)
      assert.deepEqual(reply.rows, records.slice(0, 3))
    }
  }
  assert.equal(run('/alerts critical 15m').count, 1)
  assert.equal(run('How many high-severity alerts are there in the last 15 minutes?').count, 2)
  assert.deepEqual(run('Please list all open critical alerts from 198.51.100.27 in the last hour'),
    run('/alerts critical open from 198.51.100.27 60m'))
})

test('exact left edge excluded, ending time included', () => {
  const { end, alerts } = fixture
  const sample = { ...fixture, alerts: [end, end - 899, end - 900].map(ts => ({ ...alerts[0], ts })) }
  assert.equal(runCommand('/alerts 15m', sample, 60).count, 2)
})
test('source lookup distinguishes IP addresses with the same prefix', () => {
  const result = run('Find 198.51.100.2')
  assert.equal(result.count, fixture.alerts.filter(a => a.src === '198.51.100.2').length)
  assert.equal(run('Find 198.51.100.27').count, 3)
})
test('rank, explanation and text matches use fixture records', () => {
  assert.deepEqual(run('top sources', 5).sources, windowData(fixture, 5).sources.slice(0, 5))
  assert.equal(run('Explain GN-101', 30).count, run('/find port scan 30m').count)
  assert.equal(run('/rule GN-999').kind, 'error')
  assert.equal(run('show reviewed alerts').count, 0)
  assert.equal(run('/find no match in this sample').count, 0)
})
test('ambiguous, out of range and non-app requests are inert', () => {
  for (const input of [
    '/alerts low', 'critical', '/alerts high medium', '/alerts critical 90m',
    '/alerts open reviewed', 'delete alerts', 'export everything', '/exec ls', '/open toString',
    '/open constructor', 'open __proto__', 'show alerts from 999.0.0.1', 'change my role',
    '/review all', 'review latest then reopen latest', 'mark latest', 'open reports && /clear',
    '/theme light\n/open reports', '/find 127.0.0.777', 'x'.repeat(241),
  ]) assert.equal(run(input).kind, 'error', input)
})
test('navigation uses app page names only', () => {
  for (const [request, page] of Object.entries({
    'go to the dashboard': 'dashboard', '/open overview': 'dashboard',
    '/open reports': 'reports', '/open threats': 'analytics', 'open detection rules': 'rules',
    'open live monitor': 'monitor', 'open assets': 'assets', '/settings': 'settings',
    '/open alerts': 'threat-feed',
  })) assert.deepEqual(run(request), { kind: 'open', page })
})
test('a review proposal selects a specific record and leaves state untouched', () => {
  const original = structuredClone(fixture)
  const proposal = run('mark the latest critical alert as reviewed')
  const alert = fixture.alerts.find(a => a.severity === 'Critical')
  assert.equal(proposal.alert.id, alert.id)
  assert.equal(proposal.target, 'Reviewed')
  assert.deepEqual(fixture, original)
  assert.ok(pendingReviewValid(alert, fixture))
  const newer = { ...alert, id: 'later', ts: fixture.end }
  assert.ok(pendingReviewValid(alert, { ...fixture, alerts: [newer, alert] }))
  assert.equal(pendingReviewValid(alert, { ...fixture, alerts: [{ ...alert, revision: 2 }] }), false)
  const changed = { ...fixture, alerts: [{ ...alert, status: 'Reviewed' }] }
  assert.equal(pendingReviewValid(alert, changed), false)
  assert.equal(pendingReviewValid(alert, { ...fixture, alerts: [] }), false)
  const reopen = runCommand('/reopen latest', changed, 60)
  assert.equal(reopen.target, 'Open')
  assert.equal(reopen.alert.id, alert.id)
  assert.equal(runCommand('/review latest', changed, 60).kind, 'error')
})

test('shorter time phrases, typed slash and plain-language find', () => {
  for (const prompt of [
    'show me critical alerts in last 15 minutes',
    'find all critical alerts for 15 minutes',
    'show critical alerts during the past 15 mins',
  ]) assert.deepEqual(run(prompt), run('/alerts critical 15m'))
  assert.deepEqual(run('summarize alerts over the past hour'), run('/summary 60m'))
  assert.deepEqual(run('/'), run('/help'))
})
