import { createRoot } from 'react-dom/client'
import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Bell,
  CalendarDays,
  ChevronsLeft,
  ChevronsRight,
  BookOpen,
  MonitorPlay,
  ShieldCheck,
  ChevronDown,
  Command,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Search,
  Settings2,
  ShieldAlert,
  SquareTerminal,
  X,
} from 'lucide-react'
import { windowData, locations } from '../../shared/metrics'
import { useData, offline } from './data'
import { Chart, Globe, Insights, Ranking } from './Charts'
import { Logo } from './Logo'
import { Detail, Feed, Monitor, Pill, Reports, Settings } from './Pages'
import { clock, matches } from './types'
import type { Alert, Filters, Preferences, Snapshot, Stats, Status } from './types'
import { Overview, Assets, Recommendations, Sources, Rules, WorldMap, Guide } from './Overview'
import './styles.css'
import './overview.css'
import './theme.css'
import './responsive.css'
import { Session } from './Session'
import { CommandChat } from './CommandChat'
import './commands.css'
import { QuickTheme, useAppearance } from './Appearance'

const pages = [
  ['dashboard', 'Overview', LayoutDashboard, 'Overview', ''],
  [
    'analytics',
    'Threats',
    ShieldAlert,
    'Threat Analytics',
    'Explore detection patterns and simulated source locations',
  ],
  ['threat-feed', 'Alerts', Bell, 'Alerts', 'Review detection evidence and triage open alerts'],
  ['assets', 'Assets', MonitorPlay, 'Assets', 'Local addresses seen in retained traffic and alerts'],
  ['monitor', 'Live Monitor', Activity, 'Live Monitor', 'IP traffic grouped into five-second windows'],
  ['command-chat', 'Command chat', SquareTerminal, 'Command chat', ''],
  [
    'rules',
    'Detection Rules',
    ShieldCheck,
    'Detection Rules',
    'Inspect enabled rules and their matching alerts',
  ],
  ['reports', 'Reports', FileText, 'Reports', 'Export alerts for the selected time window'],
  ['settings', 'Settings', Settings2, 'Settings', 'Manage display preferences and inspect your sensor'],
] as const
const titles = {
  search: 'Search threats',
  notifications: 'Open critical alerts',
  detail: 'Alert details',
  map: 'Attack Map',
  recommendations: 'Review recommendations',
  help: 'QuellHawk help',
  sources: 'Source IPs',
}
type Page = (typeof pages)[number][0]
type Overlay = keyof typeof titles | null
const defaults: Preferences = {
  theme: 'dark',
  name: 'Kalpesh',
  clock24: true,
  compact: false,
  bars: false,
}
function initialPrefs() {
  try {
    const prefs = { ...defaults, ...JSON.parse(localStorage.getItem('gn-prefs') || '{}') } as Preferences
    if (!['dark', 'light', 'system'].includes(prefs.theme)) prefs.theme = 'dark'
    return prefs
  } catch {
    return defaults
  }
}
function initialPage() {
  return pages.find((p) => p[0] === location.hash.slice(1))?.[0] || 'dashboard'
}
function App() {
  const [prefs, update] = useState(initialPrefs)
  const light = useAppearance(prefs.theme)
  useEffect(() => {
    try {
      localStorage.setItem('gn-prefs', JSON.stringify(prefs))
    } catch {
      /* file preview without local storage */
    }
  }, [prefs])
  return (
    <Session>
      {({ expired, signOut }) => (
        <Workspace {...{ prefs, update, light, expired, signOut }} />
      )}
    </Session>
  )
}

function Workspace({ prefs, update, light, expired, signOut }: {
  prefs: Preferences
  update: (next: Preferences) => void
  light: boolean
  expired: () => void
  signOut: () => void
}) {
  const { data, disconnected, review } = useData(expired)
  if (!data || data.health === 'Loading')
    return (
      <div className="loading">
        <Logo />
        <h2>QuellHawk</h2>
        <p>{disconnected ? 'Local service unavailable. Reconnecting…' : 'Loading sensor data…'}</p>
      </div>
    )
  return (
    <Console
      light={light}
      prefs={prefs}
      update={update}
      data={data}
      disconnected={disconnected}
      review={review}
      signOut={signOut}
    />
  )
}
function Console({
  light,
  prefs,
  update,
  data,
  disconnected,
  review,
  signOut,
}: {
  light: boolean
  prefs: Preferences
  update: (next: Preferences) => void
  data: Snapshot
  disconnected: boolean
  signOut: () => void
  review: (alert: Alert, s: Status, reason: string) => Promise<void>
}) {
  const [page, pageTo] = useState<Page>(initialPage),
    [open, setOpen] = useState(false)
  const [collapsed, collapse] = useState(false)
  const [minutes, range] = useState(60)
  const inChat = page === 'command-chat'
  const previousPage = useRef<Page>('dashboard')
  useEffect(() => {
    if (!inChat) previousPage.current = page
  }, [inChat, page])
  const commandButton = useRef<HTMLButtonElement>(null)
  const navButton = useRef<HTMLButtonElement>(null)
  const closeNav = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const desktop = matchMedia('(min-width: 961px)')
    const closeOnDesktop = () => {
      if (desktop.matches) setOpen(false)
    }
    desktop.addEventListener('change', closeOnDesktop)
    return () => desktop.removeEventListener('change', closeOnDesktop)
  }, [])
  useEffect(() => {
    if (open) closeNav.current?.focus()
  }, [open])
  const [overlay, show] = useState<Overlay>(null)
  const [filter, setFilter] = useState<Filters>({}),
    [until, interval] = useState(0)
  const [selected, choose] = useState<Alert | null>(null),
    [query, search] = useState('')
  const dialog = useRef<HTMLDialogElement>(null)
  const stats: Stats = useMemo(() => windowData(data, minutes), [data, minutes])
  const active = pages.find((p) => p[0] === page)!
  const online = data.health === 'Running' && !offline && !disconnected
  const lastUpdate = new Date(data.end * 1000)
  const subtitle =
    page === 'dashboard'
      ? lastUpdate.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) +
        '  ·  ' +
        (offline || data.mode === 'pcap' ? 'Data through ' : 'Updated ') +
        clock(data.end, prefs.clock24)
      : active[4]
  const source = offline
    ? 'Offline preview'
    : disconnected
      ? 'Disconnected'
      : data.health === 'Stopped'
        ? 'Sensor stopped'
        : data.mode === 'demo'
          ? 'Demo stream'
          : data.mode === 'pcap'
            ? 'Saved capture'
            : 'Live sensor'
  function toggleCommand() {
    go(inChat ? previousPage.current : 'command-chat')
  }
  function go(next: Page) {
    location.hash = next
    pageTo(next)
    setOpen(false)
    show(null)
    if (next !== 'command-chat' && !(inChat && next === previousPage.current)) {
      setFilter({})
      interval(0)
    }
    window.scrollTo({ top: 0 })
  }
  function feed(filters: Filters = {}, ts = 0) {
    go('threat-feed')
    setFilter(filters)
    interval(ts)
  }
  function pick(a: Alert) {
    choose(a)
    show('detail')
  }
  function startSearch() {
    search('')
    show('search')
  }
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === '/') {
        e.preventDefault()
        toggleCommand()
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        startSearch()
      }
      if (e.key === 'Escape' && !e.isComposing) {
        if (inChat && !open && !overlay) toggleCommand()
        setOpen(false)
        show(null)
      }
    }
    const hash = () => {
      pageTo(initialPage())
      setOpen(false)
      show(null)
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('hashchange', hash)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('hashchange', hash)
    }
  }, [inChat, open, overlay])
  useEffect(() => {
    if (overlay) {
      dialog.current?.showModal()
      dialog.current?.querySelector('input')?.focus()
    } else if (dialog.current?.open) {
      dialog.current.close()
      if (document.activeElement === document.body) commandButton.current?.focus({ preventScroll: true })
    }
  }, [overlay])
  const chart = (
    <Chart
      stats={stats}
      minutes={minutes}
      clock24={prefs.clock24}
      bars={prefs.bars}
      toggle={(bars) => update({ ...prefs, bars })}
      running={online}
      onPick={(ts) => feed({}, ts)}
    />
  )
  const alerts = stats.alerts
  const critical = alerts.filter((a) => a.severity === 'Critical' && a.status === 'Open')
  const common = { stats, data, feed }
  const shown = overlay === 'notifications' ? critical : alerts.filter((a) => matches(a, query))
  const current = selected && (data.alerts.find((a) => a.id === selected.id) || selected)
  return (
    <div className={`shell ${prefs.compact ? 'compact' : ''} ${collapsed ? 'collapsed' : ''}`}>
      {open && <div className="dim" onClick={() => setOpen(false)} />}
      <aside id="navigation" className={open ? 'open' : ''}>
        <div className="brandbar">
          <button className="brand" onClick={() => go('dashboard')} aria-label="QuellHawk overview">
            <Logo animate={page === 'dashboard'} />
            <span>QuellHawk</span>
          </button>
          <button
            className="collapse-button"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => collapse(!collapsed)}
          >
            {collapsed ? <ChevronsRight size={17} /> : <ChevronsLeft size={17} />}
          </button>
          <button
            ref={closeNav}
            className="close-nav"
            aria-label="Close menu"
            onClick={() => {
              setOpen(false)
              requestAnimationFrame(() => navButton.current?.focus())
            }}
          >
            <X size={18} />
          </button>
        </div>
        <nav>
          {pages.map(([slug, label, Icon]) => (
            <Fragment key={slug}>
              {slug === 'dashboard' && <small>Monitoring</small>}
              {slug === 'rules' && <small>Management</small>}
              <button
                title={label}
                aria-label={label}
                aria-current={page === slug ? 'page' : undefined}
                onClick={() => go(slug)}
              >
                <Icon size={18} />
                <span>{label}</span>
                {slug === 'threat-feed' && critical.length > 0 && (
                  <span className="bubble" title="Open critical alerts">
                    {critical.length}
                  </span>
                )}
              </button>
            </Fragment>
          ))}
        </nav>
        <div className="bottom">
          <button
            className="help-button"
            aria-label="Quick guide"
            title="QuellHawk help"
            onClick={() => {
              setOpen(false)
              show('help')
            }}
          >
            <BookOpen size={17} />
            <span>Quick guide</span>
          </button>
          {!offline && (
            <button className="help-button" title="Sign out" aria-label="Sign out" onClick={signOut}>
              <LogOut size={17} />
              <span>Sign out</span>
            </button>
          )}
        </div>
      </aside>
      <main inert={open} className={inChat ? 'chat-page' : undefined}>
        <div className="workspace">
          <header className="top">
            <button
              ref={navButton}
              className="icon menu"
              aria-label="Menu"
              aria-controls="navigation"
              aria-expanded={open}
              onClick={() => setOpen(true)}
            >
              <Menu size={20} />
            </button>
            <button
              className="mini-brand"
              aria-label="QuellHawk home"
              onClick={() => go('dashboard')}
            >
              <Logo animate={page === 'dashboard'} />
              <span>QuellHawk</span>
            </button>
            <div className="page-heading">
              <h1>{active[3]}</h1>
              <p>{inChat ? 'QuellHawk Enterprise · ' + source : subtitle}</p>
            </div>
            <div className="tools">
              <button className="search" onClick={startSearch} aria-label="Search threats and IPs">
                <Search size={15} />
                <span>Search threats, IPs…</span>
                <kbd>
                  <Command size={11} /> K
                </kbd>
              </button>
              <button
                ref={commandButton}
                className="command-opener"
                aria-label={inChat ? 'Back to previous page' : 'Open command chat'}
                aria-keyshortcuts="Control+/ Meta+/"
                title={inChat ? 'Back to previous page (Esc)' : 'Command chat (Ctrl+/ or ⌘/)'}
                onClick={toggleCommand}
              >
                {inChat ? <ArrowLeft size={17} /> : <SquareTerminal size={17} />}
                <span>{inChat ? 'Back' : 'Command chat'}</span>
              </button>
              <button
                className={'sensor-state ' + (online ? 'online' : '')}
                onClick={() => go('settings')}
                title="View sensor details"
              >
                <i />
                <span className="sensor-long">{source}</span>
                <span className="sensor-short">
                  {offline
                    ? 'Preview'
                    : disconnected
                      ? 'Offline'
                      : data.health === 'Stopped'
                        ? 'Stopped'
                        : data.mode === 'demo'
                          ? 'Demo'
                          : data.mode === 'live'
                            ? 'Live'
                            : 'File'}
                </span>
              </button>
              <QuickTheme light={light} select={(theme) => update({ ...prefs, theme })} />
              <button
                className="icon bell"
                aria-label="Critical notifications"
                onClick={() => show('notifications')}
              >
                <Bell size={19} />
                {critical.length > 0 && <span>{critical.length}</span>}
              </button>
              <button
                className="profile"
                aria-label="Profile settings"
                title="Display preferences"
                onClick={() => go('settings')}
              >
                <span className="avatar">
                  {prefs.name
                    .trim()
                    .split(/\s+/)
                    .slice(0, 2)
                    .map((word) => Array.from(word)[0])
                    .join('')
                    .toLocaleUpperCase() || 'Q'}
                </span>
                <span>
                  <b>{prefs.name}</b>
                  <small>{offline ? 'Offline preview' : 'Local analyst'}</small>
                </span>
                <ChevronDown size={14} />
              </button>
            </div>
            {page !== 'settings' && (
              <div className="range">
                <CalendarDays size={13} />
                <select
                  aria-label="Time range"
                  value={minutes}
                  onChange={(e) => {
                    range(+e.target.value)
                    interval(0)
                  }}
                >
                  {[5, 15, 30, 60].map((m) => (
                    <option key={m} value={m}>
                      {m === 60 ? 'Last hour' : 'Last ' + m + ' min'}
                    </option>
                  ))}
                </select>
                <ChevronDown size={13} />
              </div>
            )}
          </header>
          {(disconnected || data.health === 'Stopped') && (
            <div className="notice" role="alert">
              Updates have stopped. Showing the last received data. Check the local server and sensor.
            </div>
          )}
          {data.capped && (
            <div className="notice">
              High activity. Statistics cover the latest 2,000 retained alerts only.
            </div>
          )}

          <CommandChat
            active={inChat}
            source={source}
            data={data}
            stats={stats}
            minutes={minutes}
            prefs={prefs}
            navigate={go}
            view={(filters, next) => {
              range(next)
              feed(filters)
            }}
            detail={(alert, next) => {
              if (minutes !== next) interval(0)
              range(next)
              pick(alert)
            }}
            theme={(theme) => update({ ...prefs, theme })}
            review={review}
          />
          {page === 'dashboard' && (
            <Overview
              {...common}
              minutes={minutes}
              clock24={prefs.clock24}
              pick={pick}
              goAssets={() => go('assets')}
              sources={() => show('sources')}
              goRules={() => go('rules')}
              map={() => show('map')}
              advice={() => show('recommendations')}
            />
          )}
          {page === 'assets' && <Assets {...common} clock24={prefs.clock24} />}
          {page === 'rules' && <Rules {...common} />}
          {page === 'threat-feed' && (
            <Feed
              mode={data.mode}
              items={alerts}
              pick={pick}
              clock24={prefs.clock24}
              filter={filter}
              setFilter={setFilter}
              until={until}
              resetSlot={() => interval(0)}
              minutes={minutes}
            />
          )}
          {page === 'analytics' && (
            <>
              <div className="chartrow">
                {chart}
                <Insights items={stats.insights} filter={feed} />
              </div>
              <div className="two">
                <Ranking stats={stats} filter={feed} />
                <Globe places={locations(data.mode, alerts)} />
              </div>
            </>
          )}
          {page === 'monitor' && <Monitor key={minutes} stats={stats} clock24={prefs.clock24} />}
          {page === 'reports' && <Reports data={data} stats={stats} minutes={minutes} />}
          {page === 'settings' && <Settings data={data} prefs={prefs} update={update} />}
        </div>
      </main>
      <dialog
        ref={dialog}
        className={overlay === 'map' ? 'map-dialog' : ''}
        aria-label={overlay ? titles[overlay] : 'Panel'}
        onCancel={() => show(null)}
        onClick={(e) => {
          if (e.target === dialog.current) show(null)
        }}
      >
        <div className="modal">
          <div className="modalhead">
            <h2>{overlay && titles[overlay]}</h2>
            <button className="icon" aria-label="Close" onClick={() => show(null)}>
              <X size={19} />
            </button>
          </div>
          {overlay === 'sources' && <Sources {...common} />}
          {overlay === 'map' && <WorldMap {...common} />}
          {overlay === 'help' && <Guide />}
          {overlay === 'recommendations' && <Recommendations {...common} />}
          {overlay === 'detail' && current && (
            <Detail
              key={current.id}
              alert={current}
              rule={data.rules.find((r) => r.id === current.rule)!}
              clock24={prefs.clock24}
              review={(reason) => review(current, current.status === 'Open' ? 'Reviewed' : 'Open', reason)}
              related={() => feed({ query: current.src })}
            />
          )}
          {(overlay === 'search' || overlay === 'notifications') && (
            <>
              {overlay === 'search' && (
                <label className="input">
                  <Search size={16} />
                  <input
                    aria-label="Search detections"
                    placeholder="Search by IP, threat or rule"
                    value={query}
                    onChange={(e) => search(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') feed({ query })
                    }}
                  />
                </label>
              )}
              <div className="results">
                {shown.slice(0, 7).map((a) => (
                  <button key={a.id} onClick={() => pick(a)}>
                    <span>
                      <b>{a.name}</b>
                      <small>
                        {a.src} · {clock(a.ts, prefs.clock24)}
                      </small>
                    </span>
                    <Pill level={a.severity} />
                  </button>
                ))}
                {!shown.length && <div className="empty">No matching alerts in this window.</div>}
              </div>
              {shown.length > 0 && (
                <button
                  className="link"
                  onClick={() =>
                    feed(
                      overlay === 'notifications' ? { severity: 'Critical', status: 'Open' } : { query }
                    )
                  }
                >
                  View all {shown.length} results <ArrowRight size={14} />
                </button>
              )}
            </>
          )}
        </div>
      </dialog>
    </div>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
