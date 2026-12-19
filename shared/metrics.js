// Shared by the REST endpoints, the browser, and the self-contained preview.
export function windowData(data, minutes) {
  const keep = (item) => item.ts > data.end - minutes * 60
  const alerts = data.alerts.filter(keep)
  const samples = data.samples.filter(keep)
  const flows = data.flows.filter(keep)
  const totals = {
    Total: alerts.length,
    Critical: alerts.filter((a) => a.severity === 'Critical').length,
    High: alerts.filter((a) => a.severity === 'High').length,
    Medium: alerts.filter((a) => a.severity === 'Medium').length,
  }
  const width = minutes * 2
  const start = data.end - 30 * width
  const series = Array.from({ length: 30 }, (_, i) => ({
    ts: start + (i + 1) * width,
    Total: 0,
    Critical: 0,
    High: 0,
    Medium: 0,
  }))
  for (const alert of alerts) {
    const slot = series[Math.ceil((alert.ts - start) / width) - 1]
    slot.Total++
    slot[alert.severity]++
  }
  const rank = (field) => {
    const counts = new Map()
    for (const item of alerts) counts.set(item[field], (counts.get(item[field]) || 0) + 1)
    return [...counts].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count }))
  }
  const sources = rank('src')
  const types = rank('name')
  const critical = alerts.filter((a) => a.severity === 'Critical' && a.status === 'Open').length
  const insights = []
  if (critical)
    insights.push({
      title: 'Critical alerts',
      detail: `${critical} awaiting review`,
      query: '',
      severity: 'Critical',
      status: 'Open',
    })
  if (types.length)
    insights.push({
      title: types[0].name,
      detail: `${types[0].count} matches · ${Math.round((100 * types[0].count) / alerts.length)}% of alerts`,
      query: types[0].name,
    })
  if (sources.length)
    insights.push({
      title: sources[0].name,
      detail: `Most active source · ${sources[0].count} alerts`,
      query: sources[0].name,
    })
  return { alerts, flows, samples, totals, series, types, sources, insights }
}

// Synthetic locations apply only to documentation addresses in the demo.
/** @type {Array<[string, number, number]>} */
const cities = [
  ['London', -0.12, 51.5],
  ['Singapore', 103.82, 1.35],
  ['Mumbai', 72.88, 19.08],
  ['Frankfurt', 8.68, 50.11],
  ['Tokyo', 139.69, 35.68],
  ['São Paulo', -46.63, -23.55],
  ['New York', -74.0, 40.71],
  ['Nairobi', 36.82, -1.29],
  ['Sydney', 151.21, -33.87],
]
export function locations(mode, alerts) {
  if (mode !== 'demo') return []
  const result = cities.map(([city, lon, lat]) => ({ city, lon, lat, count: 0 }))
  for (const { src } of alerts) {
    const point = result.find((p) => p.city === sourceCity(mode, src))
    if (point) point.count++
  }
  return result.filter((item) => item.count).sort((a, b) => b.count - a.count)
}

// The demo generator assigns an address in TEST-NET-2 to each simulated
// external source. Real sensor addresses never receive synthetic locations.
export function sourceCity(mode, src) {
  if (mode !== 'demo' || !src.startsWith('198.51.100.')) return undefined
  return cities[Number(src.split('.')[3]) % cities.length]?.[0]
}

export function localEndpoints(record) {
  switch (record.direction) {
    case 'Inbound':
      return [record.dst]
    case 'Outbound':
      return [record.src]
    case 'Internal':
      return [...new Set([record.src, record.dst])]
    default:
      return []
  }
}

export function observedAssets(flows, alerts) {
  const rows = new Map()
  const get = (ip) => {
    if (!rows.has(ip)) rows.set(ip, { ip, count: 0, critical: 0, open: 0, last: 0 })
    return rows.get(ip)
  }
  for (const flow of flows)
    for (const ip of localEndpoints(flow)) {
      const row = get(ip)
      row.last = Math.max(flow.ts, row.last)
    }
  for (const item of alerts)
    for (const ip of localEndpoints(item)) {
      const row = get(ip)
      row.count++
      row.last = Math.max(item.ts, row.last)
      if (item.status === 'Open') {
        row.open++
        if (item.severity === 'Critical') row.critical++
      }
    }
  return [...rows.values()].sort(
    (a, b) => b.count - a.count || b.last - a.last || a.ip.localeCompare(b.ip)
  )
}

// Use the largest-remainder method so independently rounded labels do not
// add up to 99% or 101%. A completely empty series has no shares.
export function distributionShares(counts) {
  const total = counts.reduce((sum, n) => sum + n, 0)
  if (!total) return counts.map(() => 0)
  const exact = counts.map((n) => (100 * n) / total)
  const whole = exact.map(Math.floor)
  const remainder = 100 - whole.reduce((sum, n) => sum + n, 0)
  const order = exact.map((value, i) => ({ i, frac: value - whole[i] })).sort((a, b) => b.frac - a.frac)
  for (const { i } of order.slice(0, remainder)) whole[i]++
  return whole
}
