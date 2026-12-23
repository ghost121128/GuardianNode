import { matches } from './types.ts'
import type { Alert, Filters, Snapshot } from './types.ts'
import { localEndpoints, sourceCity } from '../../shared/metrics.js'

export function filterAlerts(
  items: Alert[], mode: Snapshot['mode'], filter: Filters, until = 0, width = 0
) {
  return items.filter(
    (a) =>
      (!filter.severity || filter.severity === a.severity) &&
      (!filter.status || a.status === filter.status) &&
      (!filter.asset || localEndpoints(a).includes(filter.asset)) &&
      (!filter.source || a.src === filter.source) &&
      (!filter.city || sourceCity(mode, a.src) === filter.city) &&
      matches(a, filter.query || '') &&
      (!until || (a.ts <= until && a.ts > until - width))
  )
}
