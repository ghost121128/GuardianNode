import { useMemo, useState } from 'react'
import { geoEquirectangular, geoPath } from 'd3-geo'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Bell,
  ListChecks,
  ChevronDown,
  ChevronRight,
  Database,
  DownloadCloud,
  ExternalLink,
  Globe2,
  KeyRound,
  Laptop,
  Monitor,
  Network,
  RadioTower,
  ScanLine,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'
import { distributionShares, locations, observedAssets, sourceCity } from '../../shared/metrics'
import { clock, n } from './types'
import type { Alert, Filters, Snapshot, Stats, Severity, Rule } from './types'
import land from './land.json'
import borders from './borders.json'

type FeedAction = (filters?: Filters, ts?: number) => void
type Asset = { ip: string; count: number; critical: number; open: number; last: number }
type WindowProps = { stats: Stats; data: Snapshot; feed: FeedAction }
type SectionProps = WindowProps & { clock24: boolean }
// A category keeps its color as the order changes between time windows.
const seriesColor: Record<string, string> = {
  'GN-101': '#338d87',
  'GN-102': '#c08943',
  'GN-103': 'var(--chart-line)',
  'GN-104': '#8274b7',
  'GN-105': '#6598af',
  'GN-106': '#bf6a79',
}
const icons: Record<string, LucideIcon> = {
  'GN-101': ScanLine,
  'GN-102': Database,
  'GN-103': KeyRound,
  'GN-104': RadioTower,
  'GN-105': ShieldQuestion,
  'GN-106': DownloadCloud,
}
const labels: Record<string, string> = {
  'GN-101': 'Port scan',
  'GN-102': 'Database access',
  'GN-103': 'Remote access',
  'GN-104': 'DNS spike',
  'GN-105': 'Legacy service',
  'GN-106': 'Data transfer',
}
const shortTitles: Record<string, string> = {
  'GN-101': 'Port scan detected',
  'GN-102': 'Database access',
  'GN-103': 'Remote admin traffic',
  'GN-104': 'DNS request spike',
  'GN-105': 'Legacy service traffic',
  'GN-106': 'Large outbound transfer',
}
const assetIcons = [Server, Globe2, Database, Laptop, Waypoints, Monitor]
// Friendly names exist only for the demo. Measured inputs always show the exact address.
export function assetLabel(ip: string, demo: boolean) {
  if (!demo || !ip.startsWith('10.0.0.')) return ip
  const number = Number(ip.split('.')[3])
  const type = ['Server', 'Web App', 'Database', 'Workstation', 'Gateway', 'Desktop'][number % 6]
  return type + '-' + String(Math.ceil(number / 6)).padStart(2, '0')
}
function AssetName({ ip, demo }: { ip: string; demo: boolean }) {
  const i = demo ? Number(ip.split('.')[3]) % 6 : 5
  const Icon = assetIcons[i] || Monitor
  return (
    <span className="asset-name" title={ip}>
      <Icon size={15} />
      <span>{assetLabel(ip, demo)}</span>
    </span>
  )
}

function Delta({ before, after, unit }: { before: number; after: number; unit: string }) {
  const diff = after - before
  const percent = before ? Math.round((Math.abs(diff) * 100) / before) : null
  const Icon = diff > 0 ? ArrowUp : diff < 0 ? ArrowDown : ArrowRight
  return (
    <span
      className={'delta ' + (diff > 0 ? 'up' : diff < 0 ? 'down' : 'even')}
      title={`Latest ${unit} compared with the preceding ${unit} · ${after} vs ${before}`}
    >
      <b>
        <Icon size={12} />
        {percent === null ? (diff ? 'New' : '0%') : percent + '%'}
      </b>{' '}
      vs prior {unit}
    </span>
  )
}
function Summary({
  assets,
  stats,
  data,
  feed,
  minutes,
  goAssets,
  sources,
  goRules,
}: {
  assets: Asset[]
  minutes: number
  goAssets: () => void
  sources: () => void
  goRules: () => void
} & WindowProps) {
  const split = data.end - minutes * 30
  const latest = stats.alerts.filter((a) => a.ts > split)
  const prior = stats.alerts.filter((a) => a.ts <= split)
  const active = (a: Alert) => a.status === 'Open' && a.severity === 'Critical'
  const unique = (a: Alert[]) => new Set(a.map((row) => row.src)).size
  const unit = minutes / 2 + 'm'
  const used = stats.types.length
  const cards = [
    {
      label: 'Total assets',
      number: assets.length,
      Icon: Server,
      click: goAssets,
      note: (
        <span className="delta">
          <b>{assets.filter((x) => x.count > 0).length}</b> with alerts
        </span>
      ),
    },
    {
      label: 'Critical alerts',
      number: stats.alerts.filter(active).length,
      Icon: ShieldAlert,
      click: () => feed({ severity: 'Critical', status: 'Open' }),
      note: (
        <Delta before={prior.filter(active).length} after={latest.filter(active).length} unit={unit} />
      ),
    },
    {
      label: 'Alerts',
      number: stats.alerts.length,
      Icon: Bell,
      click: () => feed(),
      note: <Delta before={prior.length} after={latest.length} unit={unit} />,
    },
    {
      label: 'Source IPs',
      number: unique(stats.alerts),
      Icon: Network,
      click: sources,
      note: <Delta before={unique(prior)} after={unique(latest)} unit={unit} />,
    },
    {
      label: 'Rules triggered',
      number: used,
      Icon: ListChecks,
      click: goRules,
      note: (
        <span className="delta">
          <b>{data.rules.length ? Math.round((100 * used) / data.rules.length) : 0}%</b> of enabled rules
        </span>
      ),
    },
  ]
  return (
    <div className="overview-summary">
      {cards.map(({ label, number, Icon, note, click }) => (
        <button key={label} className="card stat-box" onClick={click}>
          <span className="stat-label">{label}</span>
          <strong>{n(number)}</strong>
          {note}
          <span className="stat-icon">
            <Icon size={17} />
          </span>
        </button>
      ))}
    </div>
  )
}

function Trend({
  stats,
  feed,
  minutes,
  clock24,
}: {
  stats: Stats
  feed: FeedAction
  minutes: number
  clock24: boolean
}) {
  const [severity, setSeverity] = useState<'Total' | Severity>('Total')
  const count = 10
  const width = (minutes * 60) / count
  const series = Array.from({ length: count }, (_, index) => {
    const slice = stats.series.slice(3 * index, 3 * index + 3)
    return { ts: slice.at(-1)!.ts, count: slice.reduce((sum, row) => sum + row[severity], 0) }
  })
  return (
    <section className="card overview-panel trend">
      <div className="panel-head">
        <h2>Alerts over time</h2>
        <label className="select-mini">
          <select
            aria-label="Threat severity in chart"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as typeof severity)}
          >
            <option value="Total">All severities</option>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
          </select>
          <ChevronDown size={13} />
        </label>
      </div>
      <div className="trend-graph">
        <ResponsiveContainer
          width="100%"
          height="100%"
          minWidth={0}
          initialDimension={{ width: 320, height: 195 }}
        >
          <AreaChart
            data={series}
            margin={{ left: 0, top: 12, bottom: 0, right: 12 }}
            onClick={(e) => {
              if (e.activeLabel !== undefined)
                feed(
                  { severity: severity === 'Total' ? '' : severity, seconds: width },
                  Number(e.activeLabel)
                )
            }}
          >
            <CartesianGrid stroke="var(--chart-grid)" vertical={false} strokeDasharray="3 4" />
            <XAxis
              dataKey="ts"
              tickFormatter={(ts) => clock(ts, clock24, minutes >= 10)}
              axisLine={false}
              tickLine={false}
              tickMargin={11}
              minTickGap={19}
              interval="preserveStartEnd"
              height={29}
              tick={{ fontSize: 10, fill: 'var(--chart-axis)' }}
            />
            <YAxis
              width={33}
              tickCount={5}
              axisLine={false}
              tickLine={false}
              allowDecimals={false}
              tick={{ fontSize: 10.5, fill: 'var(--chart-axis)' }}
            />
            <Tooltip
              isAnimationActive={false}
              cursor={{ stroke: 'var(--chart-axis)', strokeDasharray: '3 4' }}
              content={({ active, label, payload }) =>
                active && payload?.length ? (
                  <div className="charttip">
                    <span>
                      {clock(Number(label) - width, clock24)} – {clock(Number(label), clock24)}
                    </span>
                    <b>{payload[0].value} alerts</b>
                  </div>
                ) : null
              }
            />
            <Area
              type="linear"
              dataKey="count"
              isAnimationActive={false}
              fill="var(--chart-line)"
              fillOpacity={0.1}
              stroke="var(--chart-line)"
              strokeWidth={2}
              dot={{ r: 2.5, stroke: 'var(--chart-line)', strokeWidth: 1.5, fill: 'var(--bg)' }}
              activeDot={{ r: 4, fill: 'var(--chart-line)', stroke: 'var(--bg)', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  )
}

function Distribution({ stats, data, feed }: WindowProps) {
  const [active, hover] = useState<string>('')
  const rows = data.rules
    .map((rule) => ({
      id: rule.id,
      name: labels[rule.id],
      count: stats.alerts.filter((a) => a.rule === rule.id).length,
    }))
    .filter((r) => r.count > 0)
    .sort((a, b) => b.count - a.count)
  const total = stats.alerts.length
  const shares = distributionShares(rows.map((row) => row.count))
  const current = rows.find((r) => r.id === active)
  let offset = 0
  return (
    <section className="card overview-panel allocation">
      <div className="panel-head">
        <h2>Alerts by type</h2>
      </div>
      {total ? (
        <div className="donut-wrap">
          <div className="donut">
            <svg
              viewBox="0 0 120 120"
              role="img"
              aria-label={`${total} total alerts in ${rows.length} categories`}
            >
              {rows.map((r) => {
                const length = (r.count * 100) / total,
                  start = offset
                offset += length
                const gap = rows.length === 1 ? 0 : Math.min(0.7, length * 0.15)
                return (
                  <circle
                    key={r.id}
                    cx="60"
                    cy="60"
                    r="50"
                    pathLength="100"
                    transform="rotate(-90 60 60)"
                    fill="none"
                    stroke={seriesColor[r.id]}
                    strokeWidth={current === r ? 14 : 12}
                    strokeDasharray={`${length - gap} ${100 - length + gap}`}
                    strokeDashoffset={-start}
                    opacity={!current || current === r ? 1 : 0.5}
                    onMouseEnter={() => hover(r.id)}
                    onMouseLeave={() => hover('')}
                    onClick={() => feed({ query: r.id })}
                  >
                    <title>
                      {r.name} · {r.count}
                    </title>
                  </circle>
                )
              })}
            </svg>
            <div>
              <strong>{n(current?.count ?? total)}</strong>
              <small>{current?.name ?? 'Total'}</small>
            </div>
          </div>
          <div className="key-list">
            {rows.map((r, i) => (
              <button
                key={r.id}
                onMouseEnter={() => hover(r.id)}
                onMouseLeave={() => hover('')}
                onFocus={() => hover(r.id)}
                onBlur={() => hover('')}
                onClick={() => feed({ query: r.id })}
              >
                <i style={{ color: seriesColor[r.id] }} />
                <span>{r.name}</span>
                <b>{shares[i] || '<1'}%</b>
              </button>
            ))}
          </div>
        </div>
      ) : (
        <div className="empty">No alerts in this interval.</div>
      )}
    </section>
  )
}

const projection = geoEquirectangular()
  .scale(600 / (2 * Math.PI))
  .translate([300, 144])
const geo = geoPath(projection)
const continents = geo(land as unknown as GeoJSON.FeatureCollection) || ''
const boundaries = geo(borders as GeoJSON.MultiLineString) || ''
function worldPlaces(data: Snapshot, stats: Stats) {
  return locations(data.mode, stats.alerts).map((loc) => {
    const city = String(loc.city)
    const last = stats.alerts.find((a) => sourceCity(data.mode, a.src) === city)!
    const [x, y] = projection([Number(loc.lon), Number(loc.lat)])!
    return { city, count: loc.count, severity: last.severity, x, y }
  })
}
export function WorldMap({ data, stats, feed, expand }: { expand?: () => void } & WindowProps) {
  const places = useMemo(() => worldPlaces(data, stats), [data.mode, stats.alerts])
  const [focus, setFocus] = useState<string>('')
  const chosen = places.find((p) => p.city === focus)
  return (
    <section className={expand ? 'card overview-panel map-panel' : 'map-panel expanded'}>
      {expand && (
        <div className="panel-head">
          <h2>
            {data.health === 'Running' && data.storage !== 'Memory' ? 'Live attack map' : 'Attack map'}
          </h2>
          <button onClick={expand}>
            View full map <ExternalLink size={12} />
          </button>
        </div>
      )}
      <div className="map-space">
        <div className="world-map">
          <svg
            viewBox="0 0 600 248"
            preserveAspectRatio="none"
            role="img"
            aria-label="World map of simulated external alert sources"
          >
            <path d={continents} fill="var(--map-land)" stroke="var(--map-coast)" strokeWidth=".8" />
            <path d={boundaries} fill="none" stroke="var(--map-border)" strokeWidth=".85" />
          </svg>
          {places.map((p) => (
            <button
              key={p.city}
              className={'pin ' + p.severity}
              aria-label={p.city + ' · ' + p.count + ' simulated alerts'}
              style={{
                left: p.x / 6 + '%',
                top: p.y / 2.48 + '%',
                fontSize: Math.min(15, 6 + Math.sqrt(p.count)) + 'px',
              }}
              onClick={() => feed({ city: p.city })}
              onMouseEnter={() => setFocus(p.city)}
              onMouseLeave={() => setFocus('')}
              onFocus={() => setFocus(p.city)}
              onBlur={() => setFocus('')}
            >
              <i />
            </button>
          ))}
          {chosen && (
            <div className="pin-tip">
              {chosen.city} · {chosen.count} alerts
            </div>
          )}
          {!places.length && (
            <small className="no-map">
              {data.mode === 'demo' ? 'No external events' : 'Geolocation is off'}
            </small>
          )}
        </div>
      </div>
      <div className="map-legend">
        {['Critical', 'High', 'Medium'].map((s) => (
          <button key={s} className={s} onClick={() => feed({ severity: s })}>
            <i />
            {s}
          </button>
        ))}
        {data.mode === 'demo' && <span>Simulated</span>}
      </div>
      {!expand && (
        <>
          <p>
            Each marker shows the latest alert severity for a simulated city. Select a marker to open the
            matching alerts. Real traffic stays unlocated.
          </p>
          <div className="city-list">
            {places.map((p) => (
              <button key={p.city} onClick={() => feed({ city: p.city })}>
                <i className={p.severity} />
                {p.city} <b>{p.count}</b>
                <ChevronRight size={14} />
              </button>
            ))}
          </div>
        </>
      )}
    </section>
  )
}
function Recent({
  stats,
  feed,
  pick,
  clock24,
}: {
  stats: Stats
  feed: FeedAction
  pick: (a: Alert) => void
  clock24: boolean
}) {
  return (
    <section className="card overview-panel recent">
      <div className="panel-head">
        <h2>Recent alerts</h2>
        <button onClick={() => feed()}>
          View all <ChevronRight size={13} />
        </button>
      </div>
      <div className="latest-list">
        {stats.alerts.slice(0, 4).map((a) => {
          const Icon = icons[a.rule] || ShieldAlert
          return (
            <button key={a.id} className={a.severity} onClick={() => pick(a)}>
              <span className="recent-icon">
                <Icon size={16} />
              </span>
              <span className="recent-body">
                <b>{shortTitles[a.rule] || a.name}</b>
                <small>
                  {a.src} → {a.dst}
                </small>
              </span>
              <span className="recent-state">
                <small>{clock(a.ts, clock24)}</small>
                <span>{a.severity}</span>
              </span>
            </button>
          )
        })}
        {!stats.alerts.length && <div className="empty">No alerts in this interval.</div>}
      </div>
    </section>
  )
}
function TopAssets({
  assets,
  demo,
  go,
  feed,
}: {
  assets: Asset[]
  demo: boolean
  go: () => void
  feed: FeedAction
}) {
  const list = assets.filter((a) => a.count).slice(0, 5)
  return (
    <section className="card overview-panel top-assets">
      <div className="panel-head">
        <h2>Most affected assets</h2>
        <button onClick={go}>
          View all <ChevronRight size={13} />
        </button>
      </div>
      <div className="asset-bars">
        {list.map((item) => (
          <button
            key={item.ip}
            onClick={() => feed({ asset: item.ip })}
            title={item.ip + ' · ' + item.count + ' alerts'}
          >
            <AssetName ip={item.ip} demo={demo} />
            <span className="asset-track">
              <span
                style={{
                  width: (100 * item.count) / list[0].count + '%',
                  background: 'var(--bar)',
                }}
              />
            </span>
            <b>{item.count}</b>
          </button>
        ))}
        {!list.length && <div className="empty">No affected assets.</div>}
      </div>
    </section>
  )
}

function Posture({ stats, assets, show }: { stats: Stats; assets: Asset[]; show: () => void }) {
  const total = stats.alerts.length
  const critical = stats.alerts.filter((a) => a.severity === 'Critical' && a.status === 'Open').length
  const ratio = total ? Math.round((100 * (total - stats.totals.Critical)) / total) : 0
  const count = assets.filter((a) => a.critical).length
  return (
    <section className="card overview-panel posture">
      <div className="panel-head">
        <h2>Security posture</h2>
      </div>
      <div className="posture-body">
        <div className="posture-ring">
          <svg viewBox="0 0 120 120" aria-hidden="true">
            <circle cx="60" cy="60" r="52" fill="none" stroke="var(--posture-track)" strokeWidth="8" />
            {ratio > 0 && (
              <circle
                cx="60"
                cy="60"
                r="52"
                pathLength="100"
                fill="none"
                stroke="var(--posture-start)"
                strokeWidth="8"
                strokeDasharray={`${ratio} 100`}
                strokeLinecap="butt"
                transform="rotate(-90 60 60)"
              />
            )}
          </svg>
          <div>
            <strong>{total ? ratio + '%' : '—'}</strong>
            <small>Non-critical</small>
          </div>
        </div>
        <div className="posture-copy">
          <p>
            {critical ? (
              <>
                <b>
                  {n(critical)} critical {critical === 1 ? 'alert' : 'alerts'}
                </b>{' '}
                {critical === 1 ? 'needs' : 'need'} review
                {count ? ' across ' + count + ' ' + (count === 1 ? 'asset' : 'assets') : ''}.
              </>
            ) : total ? (
              'No critical alerts are waiting for review.'
            ) : (
              'No alerts in this window.'
            )}
          </p>
          <button onClick={show}>
            Review actions <ArrowRight size={13} />
          </button>
        </div>
      </div>
    </section>
  )
}
function Timeline({
  stats,
  clock24,
  pick,
}: {
  stats: Stats
  clock24: boolean
  pick: (a: Alert) => void
}) {
  const events = stats.alerts.slice(0, 6).reverse()
  return (
    <section className="card overview-panel timeline">
      <div className="panel-head">
        <h2>Event timeline</h2>
        {events.length > 0 && (
          <small>
            {new Date(events[events.length - 1].ts * 1000).toLocaleDateString('en-GB', {
              day: 'numeric',
              month: 'short',
              year: 'numeric',
            })}
          </small>
        )}
      </div>
      {events.length ? (
        <div className="timeline-line">
          {events.map((a) => {
            return (
              <button
                key={a.id}
                className={a.severity}
                onClick={() => pick(a)}
                title={a.severity + ' · ' + a.evidence}
              >
                <span aria-label={a.severity} role="img" />
                <small>{clock(a.ts, clock24)}</small>
                <b>{shortTitles[a.rule] || a.name}</b>
              </button>
            )
          })}
        </div>
      ) : (
        <div className="empty">No events recorded.</div>
      )}
    </section>
  )
}
export function Overview({
  stats,
  data,
  feed,
  minutes,
  clock24,
  pick,
  goAssets,
  sources,
  goRules,
  map,
  advice,
}: SectionProps & {
  minutes: number
  pick: (a: Alert) => void
  goAssets: () => void
  sources: () => void
  goRules: () => void
  map: () => void
  advice: () => void
}) {
  const assets: Asset[] = useMemo(() => observedAssets(stats.flows, stats.alerts), [stats])
  return (
    <div className="overview">
      <Summary {...{ assets, stats, data, feed, minutes, goAssets, sources, goRules }} />
      <div className="overview-charts">
        <Trend {...{ stats, feed, minutes, clock24 }} />
        <Distribution {...{ stats, data, feed }} />
        <WorldMap {...{ data, stats, feed }} expand={map} />
      </div>
      <div className="overview-lower">
        <Recent {...{ stats, feed, pick, clock24 }} />
        <TopAssets {...{ assets, feed }} demo={data.mode === 'demo'} go={goAssets} />
        <Posture {...{ stats, assets }} show={advice} />
      </div>
      <Timeline {...{ stats, clock24, pick }} />
    </div>
  )
}

export function Assets({ stats, data, feed, clock24 }: SectionProps) {
  const [query, search] = useState('')
  const [scope, setScope] = useState('all')
  const demo = data.mode === 'demo'
  const assets: Asset[] = observedAssets(stats.flows, stats.alerts)
  const matches = assets.filter(
    (a) =>
      (a.ip + ' ' + assetLabel(a.ip, demo)).toLowerCase().includes(query.trim().toLowerCase()) &&
      (scope === 'all' || (scope === 'critical' ? a.critical : a.count))
  )
  return (
    <>
      <div className="filters">
        <label className="input">
          <Search size={16} />
          <input
            placeholder="Find an asset or local IP"
            value={query}
            onChange={(e) => search(e.target.value)}
          />
        </label>
        <select aria-label="Asset status" value={scope} onChange={(e) => setScope(e.target.value)}>
          <option value="all">All assets</option>
          <option value="affected">With alerts</option>
          <option value="critical">Open critical alerts</option>
        </select>
      </div>
      <section className="card table-card asset-table">
        <div className="cardhead">
          <h2>
            Observed assets <span className="count">{matches.length}</span>
          </h2>
          {demo && <small>Sample host names</small>}
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Asset</th>
                {demo && <th>Local address</th>}
                <th>Alerts</th>
                <th>Open</th>
                <th>Critical open</th>
                <th>Last seen</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {matches.map((a) => (
                <tr key={a.ip} onClick={() => feed({ asset: a.ip })}>
                  <td data-field="Asset">
                    <button className="plain">
                      <AssetName ip={a.ip} demo={demo} />
                    </button>
                  </td>
                  {demo && (
                    <td data-field="Address" className="mono">
                      {a.ip}
                    </td>
                  )}
                  <td data-field="Alerts">{a.count}</td>
                  <td data-field="Open">{a.open}</td>
                  <td data-field="Critical open">
                    {a.critical ? <span className="pill Critical">{a.critical}</span> : 0}
                  </td>
                  <td data-field="Last seen">{clock(a.last, clock24)}</td>
                  <td data-field="Details">
                    <ChevronRight size={16} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!matches.length && <div className="empty">No assets match the current filters.</div>}
      </section>
    </>
  )
}

export function Recommendations({ stats, data, feed }: WindowProps) {
  const active = data.rules
    .map((rule) => ({
      rule,
      count: stats.alerts.filter((a) => a.rule === rule.id && a.status === 'Open').length,
    }))
    .filter((r) => r.count)
    .sort((a, b) => b.rule.score - a.rule.score)
  return (
    <div className="recommendations">
      <p>
        The ring shows the share of alerts below critical severity. Of {stats.totals.Total} alerts,{' '}
        {stats.totals.Critical} were critical. This describes the alert mix only.
      </p>
      {active.map(({ rule, count }) => (
        <button
          key={rule.id}
          className={rule.severity}
          onClick={() => feed({ query: rule.id, status: 'Open' })}
        >
          <strong>
            <i />
            {rule.name}{' '}
            <span>
              {count} open <ChevronRight size={14} />
            </span>
          </strong>
          <p>{rule.advice}</p>
        </button>
      ))}
      {!active.length && <div className="empty">No alerts to review.</div>}
    </div>
  )
}

export function Rules({ stats, data, feed }: WindowProps) {
  return (
    <div className="rule-grid">
      {data.rules.map((rule: Rule) => {
        const hits = stats.alerts.filter((a) => a.rule === rule.id).length
        const Icon = icons[rule.id] || ShieldAlert
        return (
          <section className="card pad" key={rule.id}>
            <div className="panel-head">
              <h2>
                <Icon size={17} />
                {rule.name}
              </h2>
              <span className={'pill ' + rule.severity}>{rule.severity}</span>
            </div>
            <small>
              {rule.id} · Rule score {rule.score} / 100
            </small>
            <p>{rule.description}</p>
            <button className="link" onClick={() => feed({ query: rule.id })}>
              {hits} matching alerts <ArrowRight size={15} />
            </button>
          </section>
        )
      })}
    </div>
  )
}
export function Guide() {
  return (
    <div className="guide">
      <p>
        GuardianNode shows alerts generated by local network rules. A match is a reason to investigate.
      </p>
      <h3>
        <Activity size={16} /> Reading the overview
      </h3>
      <p>
        Total assets includes local addresses in retained flows and alerts. The critical count includes
        only alerts awaiting review. Arrows compare the second half of the time window with the first.
      </p>
      <h3>
        <ShieldCheck size={16} /> Reviewing alerts
      </h3>
      <p>
        Select a trend point, a rule or an asset to open matching alerts. Choose a row to see its
        evidence and mark it reviewed. You can reopen it at any time while it remains in the window.
      </p>
      <h3>
        <Globe2 size={16} /> Data sources
      </h3>
      <p>
        Sample host names and locations appear only in the demo. Local capture mode keeps addresses on
        this device. Sensor details are in Settings.
      </p>
      <h3>
        <Search size={16} /> Quick search
      </h3>
      <p>Press ⌘ K or Ctrl K to find an IP, alert or rule. Escape closes this panel.</p>
    </div>
  )
}

export function Sources({ stats, feed }: WindowProps) {
  const [query, search] = useState('')
  const rows = stats.sources.filter((s) => s.name.toLowerCase().includes(query.trim().toLowerCase()))
  return (
    <div>
      <label className="input">
        <Search size={15} />
        <input
          aria-label="Find a source IP"
          placeholder="Find a source IP"
          value={query}
          onChange={(e) => search(e.target.value)}
        />
      </label>
      <div className="results source-list">
        {rows.map(({ name, count }) => (
          <button key={name} onClick={() => feed({ source: name })}>
            <span className="mono">{name}</span>
            <small>
              {count} {count === 1 ? 'alert' : 'alerts'} <ChevronRight size={14} />
            </small>
          </button>
        ))}
        {rows.length === 0 && <div className="empty">No matching source addresses.</div>}
      </div>
    </div>
  )
}
