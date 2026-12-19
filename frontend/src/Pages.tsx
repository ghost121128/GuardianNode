import { useEffect, useState } from 'react'
import { AppearanceSelector } from './Appearance'
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  Filter,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import { bytes, clock, matches, n } from './types'
import type { Alert, Filters, Preferences, Snapshot, Stats, Rule } from './types'
import { download, offline } from './data'
import { localEndpoints, sourceCity } from '../../shared/metrics'

const pageSize = 12
function Pages({ page, setPage, total }: { page: number; setPage: (p: number) => void; total: number }) {
  if (total <= pageSize) return null
  return (
    <div className="pagination">
      <span>
        {n(page * pageSize + 1)}–{n(Math.min(total, (page + 1) * pageSize))} of {n(total)}
      </span>
      <button
        className="icon"
        aria-label="Previous page"
        disabled={!page}
        onClick={() => setPage(page - 1)}
      >
        <ChevronLeft size={16} />
      </button>
      <button
        className="icon"
        aria-label="Next page"
        disabled={(page + 1) * pageSize >= total}
        onClick={() => setPage(page + 1)}
      >
        <ChevronRight size={16} />
      </button>
    </div>
  )
}
export const Pill = ({ level }: { level: string }) => (
  <span className={'pill ' + level}>
    <i />
    {level}
  </span>
)
export function AlertTable({
  items,
  pick,
  clock24,
  more,
}: {
  items: Alert[]
  pick: (a: Alert) => void
  clock24: boolean
  more?: () => void
}) {
  const [page, setPage] = useState(0)
  const index = Math.max(0, Math.min(page, Math.ceil(items.length / pageSize) - 1))
  const list = more ? items.slice(0, 5) : items.slice(index * pageSize, (index + 1) * pageSize)
  return (
    <section className="card table-card detections">
      <div className="cardhead">
        <h2>
          {more ? 'Recent threats' : 'Detections'}
          {!more && <span className="count">{n(items.length)}</span>}
        </h2>
        {more && (
          <button className="link" onClick={more}>
            View all <ArrowRight size={15} />
          </button>
        )}
      </div>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Threat</th>
              <th>Severity</th>
              <th>Source IP</th>
              <th>Destination IP</th>
              <th>Time</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((a) => (
              <tr key={a.id} onClick={() => pick(a)}>
                <td>
                  <button className="plain">{a.name}</button>
                  <small className="narrow-info">
                    {a.src} · {clock(a.ts, clock24)} · {a.status}
                  </small>
                </td>
                <td>
                  <Pill level={a.severity} />
                </td>
                <td className="mono">{a.src}</td>
                <td className="mono">{a.dst}</td>
                <td>{clock(a.ts, clock24)}</td>
                <td>
                  <span className={'state ' + a.status}>
                    <i />
                    {a.status}
                  </span>
                </td>
                <td>
                  <ChevronRight size={15} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!items.length && <div className="empty">No alerts match this view.</div>}
      {!more && <Pages page={index} setPage={setPage} total={items.length} />}
    </section>
  )
}

export function Feed({
  mode,
  items,
  pick,
  clock24,
  filter,
  setFilter,
  until,
  resetSlot,
  minutes,
}: {
  items: Alert[]
  pick: (a: Alert) => void
  clock24: boolean
  mode: Snapshot['mode']
  filter: Filters
  setFilter: (f: Filters) => void
  until: number
  resetSlot: () => void
  minutes: number
}) {
  const width = filter.seconds || minutes * 2
  const shown = items.filter(
    (a) =>
      (!filter.severity || filter.severity === a.severity) &&
      (!filter.status || a.status === filter.status) &&
      (!filter.asset || localEndpoints(a).includes(filter.asset)) &&
      (!filter.source || a.src === filter.source) &&
      (!filter.city || sourceCity(mode, a.src) === filter.city) &&
      matches(a, filter.query || '') &&
      (!until || (a.ts <= until && a.ts > until - width))
  )
  return (
    <>
      <div className="filters">
        <label className="input">
          <Search size={16} />
          <input
            placeholder="Search IPs or threats"
            value={filter.query || ''}
            onChange={(e) => setFilter({ ...filter, query: e.target.value })}
          />
        </label>
        <select
          aria-label="Severity"
          value={filter.severity || ''}
          onChange={(e) => setFilter({ ...filter, severity: e.target.value })}
        >
          <option value="">All severities</option>
          <option>Critical</option>
          <option>High</option>
          <option>Medium</option>
        </select>
        <select
          aria-label="Status"
          value={filter.status || ''}
          onChange={(e) => setFilter({ ...filter, status: e.target.value })}
        >
          <option value="">All statuses</option>
          <option>Open</option>
          <option>Reviewed</option>
        </select>
        <button
          className="btn"
          onClick={() => {
            setFilter({})
            resetSlot()
          }}
        >
          <RotateCcw size={15} />
          Reset
        </button>
      </div>
      {(filter.asset || filter.city || filter.source) && (
        <div>
          <button
            className="btn"
            onClick={() =>
              setFilter({ ...filter, asset: undefined, city: undefined, source: undefined })
            }
          >
            <Filter size={15} />
            {filter.asset || filter.city || 'Source ' + filter.source} <X size={15} />
          </button>
        </div>
      )}
      {!!until && (
        <div>
          <button className="btn" onClick={resetSlot}>
            <Filter size={15} />
            {clock(until - width, clock24)} – {clock(until, clock24)} <X size={15} />
          </button>
        </div>
      )}
      <AlertTable
        key={JSON.stringify([filter, until, minutes])}
        items={shown}
        pick={pick}
        clock24={clock24}
      />
    </>
  )
}

export function Detail({
  alert: a,
  rule,
  clock24,
  review,
  related,
}: {
  alert: Alert
  rule: Rule
  clock24: boolean
  review: () => Promise<void>
  related: () => void
}) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(false)
  return (
    <div className="details">
      <div className="tags">
        <Pill level={a.severity} />
        <span className="mono">{a.rule}</span>
        <span>{a.status}</span>
      </div>
      <h2>{a.name}</h2>
      <p>
        {new Date(a.ts * 1000).toLocaleDateString()} · {clock(a.ts, clock24)} · Local time
      </p>
      <div className="evidence">
        <small>Rule score</small>
        <strong className={a.severity}>
          {a.score}
          <span> / 100</span>
        </strong>
        <p>{a.evidence}</p>
      </div>
      <dl>
        {Object.entries({
          Source: a.src,
          Destination: a.dst,
          'Destination port': a.port ?? 'Multiple',
          Protocol: a.protocol,
          Direction: a.direction,
        }).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
      <h3>Why this matched</h3>
      <p>{rule.description}</p>
      <h3>Suggested review</h3>
      <p>{rule.advice}</p>
      <button
        className="btn primary"
        disabled={busy}
        onClick={async () => {
          setBusy(true)
          setError(false)
          try {
            await review()
          } catch {
            setError(true)
          } finally {
            setBusy(false)
          }
        }}
      >
        {a.status === 'Open' ? (
          <>
            <Check size={16} />
            Mark reviewed
          </>
        ) : (
          <>
            <RotateCcw size={15} />
            Reopen alert
          </>
        )}
      </button>
      {error && (
        <p role="alert">Could not save the change. Check the connection and current time window.</p>
      )}
      <button className="btn" onClick={related}>
        See alerts from this source <ArrowUpRight size={15} />
      </button>
      {offline && <p>Review changes in this preview last until you reload.</p>}
    </div>
  )
}

export function Monitor({ stats, clock24 }: { stats: Stats; clock24: boolean }) {
  const [paused, freeze] = useState<Stats | null>(null),
    [q, query] = useState(''),
    [page, setPage] = useState(0)
  const view = paused || stats
  const total = (key: 'packets' | 'bytes' | 'flows' | 'dropped') =>
    view.samples.reduce((s, v) => s + v[key], 0)
  const flows = view.flows.filter((f) =>
    [f.src, f.dst, f.protocol, f.direction, f.port].join(' ').toLowerCase().includes(q.toLowerCase())
  )
  const current = Math.max(0, Math.min(page, Math.ceil(flows.length / pageSize) - 1))
  return (
    <>
      <div className="summary">
        {Object.entries({
          'IP packets': n(total('packets')),
          'IP traffic': bytes(total('bytes')),
          'Flow records': n(total('flows')),
          'Overflow packets': n(total('dropped')),
        }).map(([k, v]) => (
          <div className="card" key={k}>
            <small>{k}</small>
            <strong>{v}</strong>
          </div>
        ))}
      </div>
      <div className="filters">
        <label className="input">
          <Search size={16} />
          <input
            value={q}
            placeholder="Filter by IP, protocol or port"
            onChange={(e) => {
              query(e.target.value)
              setPage(0)
            }}
          />
        </label>
        {!offline && (
          <button className="btn" onClick={() => freeze(paused ? null : stats)}>
            {paused ? (
              <>
                <Play size={15} />
                Resume view
              </>
            ) : (
              <>
                <Pause size={15} />
                Pause view
              </>
            )}
          </button>
        )}
      </div>
      <section className="card table-card traffic-table">
        <div className="cardhead">
          <h2>Recent traffic</h2>
          <small>{paused ? 'View paused' : 'Latest 500 records'}</small>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  'Time',
                  'Source',
                  'Destination',
                  'Port',
                  'Protocol',
                  'Direction',
                  'Packets',
                  'Size',
                ].map((h) => (
                  <th key={h}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {flows.slice(current * pageSize, (current + 1) * pageSize).map((f, i) => (
                <tr key={i}>
                  <td data-field="Time">{clock(f.ts, clock24)}</td>
                  <td data-field="Source" className="mono">
                    {f.src}
                  </td>
                  <td data-field="Destination" className="mono">
                    {f.dst}
                  </td>
                  <td data-field="Port">{f.port ?? '—'}</td>
                  <td data-field="Protocol">{f.protocol}</td>
                  <td data-field="Direction">{f.direction}</td>
                  <td data-field="Packets">{n(f.packets)}</td>
                  <td data-field="Size">{bytes(f.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!flows.length && <div className="empty">No matching traffic in this window.</div>}
        <Pages total={flows.length} page={current} setPage={setPage} />
      </section>
    </>
  )
}

export function Reports({ data, stats, minutes }: { data: Snapshot; stats: Stats; minutes: number }) {
  const report = {
    mode: data.mode,
    windowMinutes: minutes,
    through: new Date(data.end * 1000).toISOString(),
    capped: data.capped,
    totals: stats.totals,
    insights: stats.insights.map((i) => [i.title, i.detail]),
    alerts: stats.alerts,
  }
  const cols = [
    'id',
    'ts',
    'rule',
    'name',
    'severity',
    'status',
    'src',
    'dst',
    'protocol',
    'port',
    'direction',
    'score',
    'evidence',
  ] as const
  const csv = [
    'mode,' + cols.join(','),
    ...stats.alerts.map((a) =>
      [data.mode, ...cols.map((k) => a[k] ?? '')]
        .map((v) => '"' + String(v).replaceAll('"', '""') + '"')
        .join(',')
    ),
  ].join('\r\n')
  const file = 'guardiannode-' + data.mode + '-' + data.end
  return (
    <>
      <section className="card pad report">
        <h2>Threat report</h2>
        <p>
          Last {minutes} minutes through {new Date(data.end * 1000).toLocaleString()} ·{' '}
          {data.mode === 'demo'
            ? 'Simulated data'
            : data.mode === 'pcap'
              ? 'Saved capture'
              : 'Live sensor'}
        </p>
        <div className="summary">
          {Object.entries(stats.totals).map(([key, value]) => (
            <div key={key} className={key}>
              <small>{key}</small>
              <strong>{value}</strong>
            </div>
          ))}
        </div>
        <p>
          Reports include IP addresses, evidence and review statuses for the entire selected window. Keep
          them private.
        </p>
      </section>
      <div className="two">
        {[
          {
            name: 'Alert log',
            ext: 'csv',
            desc: 'Open each detection as a row in a spreadsheet.',
            Icon: FileSpreadsheet,
            go: () => download(file + '.csv', csv, 'text/csv'),
          },
          {
            name: 'Investigation report',
            ext: 'json',
            desc: 'Keep severity counts, insights and alert details together.',
            Icon: FileJson,
            go: () => download(file + '.json', JSON.stringify(report, null, 2), 'application/json'),
          },
        ].map(({ name, ext, desc, Icon, go }) => (
          <section className="card pad report" key={ext}>
            <Icon className="cyan" size={25} />
            <h2>{name}</h2>
            <p>{desc}</p>
            <button className="btn" onClick={go}>
              <Download size={16} />
              Download {ext.toUpperCase()}
            </button>
          </section>
        ))}
      </div>
    </>
  )
}

export function Settings({
  data,
  prefs,
  update,
}: {
  data: Snapshot
  prefs: Preferences
  update: (p: Preferences) => void
}) {
  const [name, setName] = useState(prefs.name)
  const [saved, setSaved] = useState(false)
  useEffect(() => {
    if (saved) {
      const t = setTimeout(() => setSaved(false), 2000)
      return () => clearTimeout(t)
    }
  }, [saved])
  return (
    <>
      <div className="two">
        <section className="card pad settings">
          <h2>
            <SlidersHorizontal size={18} />
            Display preferences
          </h2>
          <AppearanceSelector theme={prefs.theme} select={(theme) => update({ ...prefs, theme })} />
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (name.trim()) {
                update({ ...prefs, name: name.trim() })
                setSaved(true)
              }
            }}
          >
            <label>
              Display name
              <div className="input">
                <input value={name} required maxLength={32} onChange={(e) => setName(e.target.value)} />
              </div>
            </label>
            <button className="btn" disabled={!name.trim()}>
              {saved ? 'Saved' : 'Save name'}
            </button>
          </form>
          {(
            [
              ['clock24', 'Use 24-hour time'],
              ['compact', 'Compact table rows'],
              ['bars', 'Use bar charts'],
            ] as const
          ).map(([id, title]) => (
            <label key={id}>
              {title}
              <input
                type="checkbox"
                checked={prefs[id]}
                onChange={() => update({ ...prefs, [id]: !prefs[id] })}
              />
            </label>
          ))}
        </section>
        <section className="card pad settings">
          <h2>
            <Radio size={18} />
            Sensor details
          </h2>
          <dl>
            {Object.entries({
              Source: offline
                ? 'Offline sample'
                : data.mode === 'demo'
                  ? 'Synthetic stream'
                  : data.mode === 'pcap'
                    ? 'Saved capture'
                    : 'Local interface',
              Storage: data.storage,
              'Batch interval': '5 seconds',
              Detection: '6 local rules',
              'Automated response': 'Off',
              'AI model': 'Not connected',
            }).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
          <p>
            <Database size={14} /> Input selection is local to the server. No packet contents are saved.
          </p>
        </section>
      </div>
      <section className="card pad settings">
        <h2>
          <ShieldCheck size={18} />
          Detection rules
        </h2>
        <p>Scores express rule priority. They are not probabilities of compromise.</p>
        {data.rules.map((rule) => (
          <div key={rule.id} className="rule">
            <span className="mono">{rule.id}</span>
            <div>
              <b>{rule.name}</b>
              <p>{rule.description}</p>
            </div>
            <Pill level={rule.severity} />
          </div>
        ))}
      </section>
    </>
  )
}
