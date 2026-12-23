import { useEffect, useRef, useState } from 'react'
import { ArrowRight, ArrowUp, ChevronRight, Clock3, CornerDownLeft, SquareTerminal, Trash2, X } from 'lucide-react'
import { examples, pendingReviewValid, runCommand } from './commands'
import type { Destination, Result } from './commands'
import { offline } from './data'
import { clock, n } from './types'
import type { Alert, Filters, Preferences, Snapshot, Stats, Status } from './types'

type Props = {
  active: boolean
  source: string
  data: Snapshot
  stats: Stats
  minutes: number
  prefs: Preferences
  onClose: () => void
  navigate: (page: Destination) => void
  view: (filters: Filters, minutes: number) => void
  detail: (alert: Alert, minutes: number) => void
  theme: (mode: Preferences['theme']) => void
  review: (alert: Alert, status: Status, reason: string) => Promise<void>
}
type Entry = { id: number; input: string; result: Result; outcome?: string }
const levels = ['Critical', 'High', 'Medium'] as const
const countText = (count: number) => n(count) + (count === 1 ? ' alert' : ' alerts')
const rangeText = (minutes: number) => 'Last ' + minutes + ' min'

function Breakdown({ totals, minutes, view }: {
  totals: Stats['totals']; minutes: number; view: Props['view']
}) {
  return (
    <div className="cc-breakdown">
      <div className="cc-bar" aria-hidden>
        {levels.map(level => <i key={level} className={'cc-' + level} style={{ flex: totals[level] }} />)}
      </div>
      <div className="cc-levels">
        {levels.map(level => (
          <button key={level} onClick={() => view({ severity: level }, minutes)}>
            <i className={'cc-' + level} /> <strong>{n(totals[level])}</strong> {level}
          </button>
        ))}
      </div>
    </div>
  )
}

export function CommandChat({ active, source, data, stats, minutes, prefs, onClose, navigate,
  view, detail, theme, review }: Props) {
  const [history, setHistory] = useState<Entry[]>([])
  const [draft, setDraft] = useState('')
  const [recall, setRecall] = useState(-1)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const lastDraft = useRef('')
  const next = useRef(0)
  const input = useRef<HTMLInputElement>(null)
  const log = useRef<HTMLDivElement>(null)
  const pending = useRef<number | null>(null)
  const last = history.at(-1)
  const time = (alert: Alert) => clock(alert.ts, prefs.clock24)

  function resolve(id: number, outcome: string) {
    setHistory(prev => prev.map(entry => entry.id === id ? { ...entry, outcome } : entry))
  }
  function cancelPending() {
    setReason('')
    if (pending.current !== null) resolve(pending.current, 'Cancelled. No changes made.')
    pending.current = null
  }
  useEffect(() => {
    if (!active) {
      cancelPending()
      setDraft('')
      setRecall(-1)
      lastDraft.current = ''
    } else input.current?.focus()
  }, [active])
  // Keep reads synchronized with the rolling dashboard window. Never retarget a proposal.
  useEffect(() => {
    if (!active) return
    setHistory(prev => prev.length ? prev.map(entry => {
      const { kind } = entry.result
      if (kind !== 'alerts' && kind !== 'top' && kind !== 'summary' && kind !== 'rule') return entry
      return { ...entry, result: runCommand(entry.input, data, entry.result.minutes) }
    }) : prev)
  }, [data, active])
  useEffect(() => {
    const box = log.current
    if (box && active) {
      const latest = box.lastElementChild as HTMLElement | null
      box.scrollTop = latest && latest.clientHeight > box.clientHeight ? latest.offsetTop : box.scrollHeight
    }
  }, [active, last?.id, last?.outcome])
  if (!active) return null

  function submit(raw: string) {
    if (!raw.trim() || busy) return
    const request = raw.length > 240 ? raw.slice(0, 240) + '…' : raw.trim()
    const result = runCommand(raw, data, minutes)
    cancelPending()
    setDraft('')
    setRecall(-1)
    lastDraft.current = ''
    input.current?.focus()
    if (result.kind === 'clear') {
      setHistory([])
      return
    }
    const id = ++next.current
    if (result.kind === 'review') pending.current = id
    setHistory(prev => [...prev.slice(-39), { id, input: request, result }])
    if (result.kind === 'theme') theme(result.theme)
    if (result.kind === 'open') navigate(result.page)
  }

  async function confirm(entry: Entry) {
    const result = entry.result
    if (result.kind !== 'review' || pending.current !== entry.id || busy) return
    if (!offline && (!reason.trim() || source === 'Disconnected')) return
    pending.current = null
    if (!pendingReviewValid(result.alert, data)) {
      resolve(entry.id, 'This alert changed. Run the request again.')
      return
    }
    setBusy(true)
    try {
      await review(result.alert, result.target, reason.trim())
      resolve(entry.id, 'Changed to ' + result.target + (offline ? ' in this sample. Reload to reset.' : '.'))
      setReason('')
    } catch {
      resolve(entry.id, 'Review failed. Check the alert before trying again.')
    } finally {
      setBusy(false)
      input.current?.focus()
    }
  }

  function suggestions(full: boolean) {
    return (
      <div className="cc-suggestions">
        {examples.slice(0, full ? undefined : 4).map(([command, phrase]) => (
          <button key={command} type="button" onClick={() => submit(command)}>
            <span>{phrase}</span><code>{command}</code><ChevronRight size={14} />
          </button>
        ))}
      </div>
    )
  }

  function response(entry: Entry) {
    const result = entry.result
    switch (result.kind) {
      case 'alerts':
        return <>
          <strong>{countText(result.count)}</strong>
          {!result.count && <p>Try a wider time window or fewer filters.</p>}
          <div className="cc-alerts">
            {result.rows.map(row =>
              <button key={row.id} onClick={() => detail(row, result.minutes)}>
                <i className={'cc-' + row.severity} />
                <span>{row.name}<small>{row.src} · {row.severity} · {row.status}</small></span>
                <time>{time(row)}</time><ChevronRight size={14} />
              </button>
            )}
          </div>
          <button className="cc-link" onClick={() => view(result.filters, result.minutes)}>
            Open filtered alerts <ArrowRight size={14} />
          </button>
        </>
      case 'summary':
        return <>
          <strong>{countText(result.totals.Total)}</strong>
          <Breakdown totals={result.totals} minutes={result.minutes} view={view} />
          <button className="cc-link" onClick={() => view({}, result.minutes)}>All alerts <ArrowRight size={14} /></button>
        </>
      case 'top':
        return <>
          <strong>{result.sources.length ? 'Top sources by alert count' : 'No sources in this window'}</strong>
          <div className="cc-sources">
            {result.sources.map(row =>
              <button key={row.name} onClick={() => view({ source: row.name }, result.minutes)}>
                <code>{row.name}</code>
                <span><i style={{ width: (100 * row.count / result.sources[0].count) + '%' }} /></span>
                <b>{n(row.count)}</b><ChevronRight size={14} />
              </button>
            )}
          </div>
        </>
      case 'rule':
        return <>
          <strong>{result.rule.id} · {result.rule.name}</strong>
          <p>{result.rule.description}</p><p>{result.rule.advice}</p>
          <button className="cc-link" onClick={() => view({ query: result.rule.id }, result.minutes)}>
            View {countText(result.count)} <ArrowRight size={14} />
          </button>
        </>
      case 'status':
        return <p>{source} · {data.rules.length} rules · {data.storage}. Last observation at {new Date(data.end * 1000).toLocaleString()}.</p>
      case 'review':
        return <>
          <strong>{result.target === 'Reviewed' ? 'Mark this alert as reviewed?' : 'Reopen this alert?'}</strong>
          <p>{result.alert.name} · {result.alert.severity} · {result.alert.src} · {time(result.alert)}</p>
          <code>{result.alert.id}</code>
          <p>{result.alert.status} → {result.target} · {result.alert.evidence}</p>
          {entry.outcome ? <p role="status">{entry.outcome}</p> :
            <>
            {!offline && <label className="gn-reason">
              Review reason
              <input value={reason} onChange={e => setReason(e.target.value)}
                maxLength={240} placeholder="What did you check?" />
            </label>}
            <div className="cc-confirm">
              <button disabled={busy || (!offline && !reason.trim()) || source === 'Disconnected'}
                onClick={() => confirm(entry)}>Confirm change</button>
              <button disabled={busy} onClick={() => { cancelPending(); input.current?.focus() }}>Cancel</button>
              {offline && <small>Sample only</small>}
            </div>
            </>}
        </>
      case 'help':
        return <>
          <strong>Available commands</strong>
          <p>Choose a row to run it. Use 5m, 15m, 30m or 60m for time. Combine one severity with open or reviewed.</p>
          <p>Use /open with overview, threats, alerts, assets, monitor, rules, reports or settings. Use /find with a source IP or text.</p>
          {suggestions(true)}
        </>
      case 'error':
        return <><p>{result.message}</p><button className="cc-link" onClick={() => submit('/help')}>Browse commands <ArrowRight size={14} /></button></>
      case 'theme':
        return <p>Appearance set to {result.theme}.</p>
      case 'open':
        return <p>Opened {result.page === 'threat-feed' ? 'alerts' : result.page}.</p>
      case 'clear':
        return null
    }
  }

  return (
    <section className="cc" aria-label="GuardianNode Enterprise">
      <div className="cc-head">
        <SquareTerminal className="cc-logo" size={23} />
        <div><h2>Command chat</h2><small>Enterprise · {source}</small></div>
        <span className="cc-window"><Clock3 size={13} /> {rangeText(minutes)}</span>
        {history.length > 0 && <button className="icon" title="Clear chat" aria-label="Clear chat"
          onClick={() => submit('/clear')}><Trash2 size={16} /></button>}
        <button className="icon" aria-label="Close command chat" onClick={onClose}><X size={19} /></button>
      </div>
      {data.capped && <small className="cc-warning">Limited to the latest 2,000 alerts.</small>}
      <div ref={log} className="cc-log" role="log" aria-label="Command history" aria-relevant="additions text">
        {!history.length ?
          <div className="cc-welcome">
            <div className="cc-summary">
              <strong>{countText(stats.totals.Total)}</strong>
              <small>{rangeText(minutes)} · through {clock(data.end, prefs.clock24)}</small>
            </div>
            <Breakdown totals={stats.totals} minutes={minutes} view={view} />
            <div className="cc-label">Try a command <button onClick={() => submit('/help')}>View all <ArrowRight size={13} /></button></div>
            {suggestions(false)}
          </div>
          : history.map(entry => (
            <article key={entry.id}>
              <div className="cc-prompt"><ChevronRight size={16} /><code>{entry.input}</code></div>
              {'minutes' in entry.result && entry.result.kind !== 'review' && entry.result.minutes !== undefined && <small>{rangeText(entry.result.minutes)} · through {clock(data.end, prefs.clock24)}</small>}
              <div className="cc-response">{response(entry)}</div>
            </article>
          ))}
      </div>
      <form className="cc-compose" onSubmit={event => { event.preventDefault(); submit(draft) }}>
        <div className="cc-line">
          <ChevronRight size={18} />
          <input ref={input} aria-label="Command" autoCorrect="off" spellCheck={false} autoComplete="off"
            autoCapitalize="off" placeholder="Enter a request or /help" value={draft} maxLength={240}
            onChange={event => { setDraft(event.target.value); setRecall(-1) }}
            onKeyDown={event => {
              if (event.nativeEvent.isComposing || !history.length) return
              if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return
              event.preventDefault()
              if (recall === -1) lastDraft.current = draft
              const i = Math.min(history.length - 1, Math.max(-1, recall + (event.key === 'ArrowUp' ? 1 : -1)))
              setRecall(i)
              setDraft(i < 0 ? lastDraft.current : history[history.length - 1 - i].input)
            }} />
          <button type="submit" title="Run command" aria-label="Run command" disabled={!draft.trim() || busy}>
            <ArrowUp size={17} strokeWidth={2.4}/>
          </button>
        </div>
        <div className="cc-foot">
          <button type="button" onClick={() => submit('/help')}>/help</button>
          <span>{last?.result.kind === 'review' && !last.outcome ? 'Confirm or cancel above' : '↑ ↓ History'}</span>
          <span><CornerDownLeft size={12} /> Run</span>
          <span>Esc Close</span>
        </div>
      </form>
    </section>
  )
}
