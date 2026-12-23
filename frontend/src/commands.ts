import { windowData } from '../../shared/metrics.js'
import { filterAlerts } from './filter.ts'
import type { Alert, Filters, Preferences, Snapshot, Stats, Status } from './types.ts'

export const destinations = {
  overview: 'dashboard', dashboard: 'dashboard', threats: 'analytics', analytics: 'analytics',
  alerts: 'threat-feed', 'threat feed': 'threat-feed', assets: 'assets', reports: 'reports',
  monitor: 'monitor', 'live monitor': 'monitor', rules: 'rules', 'detection rules': 'rules',
  settings: 'settings',
} as const
export type Destination = typeof destinations[keyof typeof destinations]
type Theme = Preferences['theme']
export type Request =
  | { kind: 'open'; page: Destination }
  | { kind: 'theme'; theme: Theme }
  | { kind: 'error'; message: string }
  | { kind: 'clear' | 'help' | 'status' }
  | { kind: 'rule'; id: string; minutes: number }
  | { kind: 'summary'; minutes: number }
  | { kind: 'top'; minutes: number }
  | { kind: 'alerts'; filters: Filters; minutes: number }
  | { kind: 'review'; target: Status; filters: Filters; minutes: number }

export const examples = [
  ['/alerts critical 15m', 'Show critical alerts from the last 15 minutes'],
  ['/top sources', 'Which IPs triggered the most alerts?'],
  ['/rule GN-101', 'Explain GN-101'],
  ['/open reports', 'Open reports'],
  ['/summary 30m', 'Summarize the last 30 minutes'],
  ['/alerts high open', 'Show open high severity alerts'],
  ['/find 198.51.100.27', 'Find 198.51.100.27'],
  ['/status', 'Show sensor status'],
  ['/review latest critical', 'Mark the latest critical alert as reviewed'],
  ['/reopen latest', 'Reopen the latest alert'],
  ['/theme light', 'Switch to light mode'],
  ['/theme dark', 'Use dark mode'],
  ['/theme system', 'Use system theme'],
  ['/clear', 'Clear chat'],
  ['/help', 'What can I do?'],
] as const

const error = (message: string): Request => ({ kind: 'error', message })
const unsupported = () => error('Try “show open alerts”, “open reports” or /help for the full list.')
const validIPv4 = (text: string) =>
  /^(?:\d{1,3}\.){3}\d{1,3}$/.test(text) &&
  text.split('.').every(part => String(Number(part)) === part && Number(part) <= 255)

// Recognize complete requests only. Extra words must never turn into a broader query or a write.
export function parseCommand(input: string, current: number): Request {
  if (input.length > 240 || /[\r\n]/.test(input)) return error('Enter one request of up to 240 characters.')
  const raw = input.trim().toLowerCase().replace(/\s+/g, ' ')
  const slash = raw.startsWith('/')
  let text = slash ? raw.slice(1) : raw.replace(/[?!.]+$/, '')
    .replace(/^(?:can you |could you |would you )?(?:please )?/, '').replace(/ please$/, '')
  if (raw === '/' || /^(?:help|commands|what can (?:you|i) do)$/.test(text)) return { kind: 'help' }
  if (/^clear(?: chat| history)?$/.test(text)) return { kind: 'clear' }
  if (/^(?:(?:show|check) )?(?:sensor |system )?status$/.test(text)) return { kind: 'status' }

  const nav = text.match(/^(?:open|go to|take me to|navigate to|show me) (?:the )?(.+?)(?: page)?$/)
  if (nav && Object.hasOwn(destinations, nav[1]) && !/^show me alerts$/.test(text))
    return { kind: 'open', page: destinations[nav[1] as keyof typeof destinations] }
  if (slash && Object.hasOwn(destinations, text) && text !== 'alerts')
    return { kind: 'open', page: destinations[text as keyof typeof destinations] }

  const theme = text.match(/^(?:(?:switch to|use|set|enable|change to) )?(?:theme(?: to)? )?(light|dark|system)(?: mode| theme)?$/)
  if (theme) return { kind: 'theme', theme: theme[1] as Theme }
  if (text === 'theme') return error('Choose light, dark or system. Try /theme light.')

  let minutes = current
  text = text.replace(/ (?:(?:in|over|from|for|during) )?(?:the )?(?:last |past )?(?:(\d+) ?(minutes?|mins?|m|hours?|h)|(hour))$/,
    (_, value, unit, hour) => {
      minutes = hour ? 60 : Number(value) * (unit.startsWith('h') ? 60 : 1)
      return ''
    })
  if (![5, 15, 30, 60].includes(minutes)) return error('Choose 5m, 15m, 30m or 60m. Try /alerts critical 15m.')
  if (/^(?:(?:show|give)(?: me)? )?(?:a |the )?(?:summary|summari[sz]e(?: (?:the )?alerts)?|alert summary|threat summary|what happened)$/.test(text))
    return { kind: 'summary', minutes }
  if (/^(?:(?:show|list)(?: me)? )?(?:the )?(?:top(?: 5)?(?: source ips| sources| ips)?|most active sources|which ips triggered the most alerts)$/.test(text))
    return { kind: 'top', minutes }
  const rule = text.match(/^(?:explain |show |what is )?(?:rule )?(gn-\d{3})$/)
  if (rule) return { kind: 'rule', minutes, id: rule[1].toUpperCase() }
  const search = text.match(/^(?:find|search(?: for)?) (.{1,80})$/)
  if (search && (slash || !/^find .*\balerts?\b/.test(text))) {
    if (/^[\d.]+$/.test(search[1]) && search[1].includes('.')) {
      return validIPv4(search[1]) ? { kind: 'alerts', minutes, filters: { source: search[1] } }
        : error('Enter a complete source IPv4 address, such as 198.51.100.27.')
    }
    return { kind: 'alerts', minutes, filters: { query: search[1] } }
  }

  const action = text.match(/^(review|reopen|mark) (?:the )?latest(?: (critical|high|medium))?(?: alert)?( as reviewed)?$/)
  if (action && (action[1] === 'mark') === Boolean(action[3])) {
    const target: Status = action[1] === 'reopen' ? 'Open' : 'Reviewed'
    const filters: Filters = { status: target === 'Open' ? 'Reviewed' : 'Open' }
    if (action[2]) filters.severity = title(action[2])
    return { kind: 'review', target, minutes, filters }
  }
  const filters: Filters = {}
  const source = text.match(/ (?:from|source) (\S+)$/)
  if (source) {
    if (!validIPv4(source[1])) return error('Use a complete source IP. Try /alerts from 198.51.100.27.')
    filters.source = source[1]
    text = text.slice(0, source.index)
  }
  text = text.replace(/^(?:show|list|get|display|count|find)(?: me)? |^how many /, '')
    .replace(/^(?:all |the )/, '').replace(/ are there$/, '')
    .replace(/\b(critical|high|medium)[ -]severity\b/, '$1')
  const parts = text.split(' ')
  if (!parts.some(word => /^alerts?$/.test(word))) return unsupported()
  let noun = false
  for (const word of parts) {
    if (/^alerts?$/.test(word) && !noun) noun = true
    else if (/^(critical|high|medium)$/.test(word) && !filters.severity) filters.severity = title(word)
    else if (/^(open|reviewed)$/.test(word) && !filters.status) filters.status = title(word)
    else return unsupported()
  }
  return { kind: 'alerts', filters, minutes }
}

function title(text: string) {
  return text[0].toUpperCase() + text.slice(1)
}

export function runCommand(input: string, data: Snapshot, current: number) {
  const request = parseCommand(input, current)
  if (!('minutes' in request)) return request
  const { minutes } = request
  const stats: Stats = windowData(data, minutes)
  if (request.kind === 'summary') return { kind: 'summary', minutes, totals: stats.totals } as const
  if (request.kind === 'top') return { kind: 'top', minutes, sources: stats.sources.slice(0, 5) } as const
  if (request.kind === 'rule') {
    const rule = data.rules.find(item => item.id === request.id)
    if (!rule) return { kind: 'error', message: 'Unknown rule. Open Detection Rules to see the available IDs.' } as const
    return { kind: 'rule', minutes, rule, count: stats.alerts.filter(a => a.rule === rule.id).length } as const
  }
  const matches = filterAlerts(stats.alerts, data.mode, request.filters)
  if (request.kind === 'review') {
    if (!matches.length) return { kind: 'error', message: 'No matching ' + request.filters.status?.toLowerCase() + ' alert in the last ' + minutes + ' minutes.' } as const
    const alert = matches.reduce((latest, item) => item.ts > latest.ts ? item : latest)
    return { kind: 'review', minutes, alert, target: request.target } as const
  }
  return { kind: 'alerts', minutes, filters: request.filters, count: matches.length,
    rows: matches.slice(0, 3) } as const
}

export type Result = ReturnType<typeof runCommand>
export function pendingReviewValid(record: Alert, data: Snapshot) {
  const now = data.alerts.find(row => row.id === record.id)
  return now?.status === record.status && now.ts === record.ts && now.rule === record.rule && now.revision === record.revision
}
