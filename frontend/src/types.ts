export type Severity = 'Critical' | 'High' | 'Medium'
export type Status = 'Open' | 'Reviewed'
export type Alert = {
  id: string
  rule: string
  ts: number
  src: string
  dst: string
  direction: string
  protocol: string
  port: number | null
  severity: Severity
  score: number
  name: string
  evidence: string
  status: Status
  revision: number
}
export type Flow = Pick<Alert, 'ts' | 'src' | 'dst' | 'protocol' | 'direction' | 'port'> & {
  bytes: number
  packets: number
}
export type Rule = Pick<Alert, 'name' | 'severity' | 'score'> & {
  id: string
  description: string
  advice: string
}
export type Snapshot = {
  mode: 'demo' | 'pcap' | 'live'
  health: 'Loading' | 'Running' | 'Complete' | 'Stopped'
  storage: string
  end: number
  alerts: Alert[]
  rules: Rule[]
  flows: Flow[]
  capped: boolean
  samples: { ts: number; packets: number; bytes: number; flows: number; dropped: number }[]
}
export type Filters = {
  severity?: string
  status?: string
  query?: string
  city?: string
  source?: string
  asset?: string
  seconds?: number
}
export type Preferences = {
  theme: 'light' | 'dark' | 'system'
  name: string
  clock24: boolean
  compact: boolean
  bars: boolean
}
export type Datum = Record<'ts' | 'Total' | Severity, number>
export type Insight = Filters & { title: string; detail: string }
export type Stats = {
  alerts: Alert[]
  samples: Snapshot['samples']
  flows: Flow[]
  series: Datum[]
  insights: Insight[]
  totals: Record<'Total' | Severity, number>
  sources: { name: string; count: number }[]
  types: { name: string; count: number }[]
}
export const n = (value: number) => value.toLocaleString('en-US')
export function clock(ts: number, clock24 = true, short = false) {
  return new Date(ts * 1000).toLocaleTimeString(clock24 ? 'en-GB' : 'en-US', {
    hour: '2-digit',
    minute: '2-digit',
    second: short ? undefined : '2-digit',
    hour12: !clock24,
  })
}
export function bytes(value: number) {
  if (value < 1024) return value + ' B'
  if (value < 1024 ** 2) return (value / 1024).toFixed(1) + ' KiB'
  return (value / 1024 ** 2).toFixed(1) + ' MiB'
}
export const matches = (a: Alert, q: string) =>
  [a.name, a.src, a.dst, a.rule, a.severity, a.protocol, a.port, a.direction, a.evidence, a.status]
    .join(' ')
    .toLowerCase()
    .includes(q.trim().toLowerCase())
