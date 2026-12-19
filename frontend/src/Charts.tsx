import { useState, useMemo } from 'react'
import {
  Area,
  AreaChart,
  BarChart,
  Bar,
  CartesianGrid,
  Tooltip,
  XAxis,
  YAxis,
  ResponsiveContainer,
} from 'recharts'
import { geoOrthographic, geoPath, geoGraticule10 } from 'd3-geo'
import {
  Activity,
  ArrowRight,
  ChartColumn,
  ChartSpline,
  ChevronRight,
  Globe2,
  Radar,
  ScanLine,
  ShieldAlert,
  ListChecks,
} from 'lucide-react'
import land from './land.json'
import { clock } from './types'
import type { Filters, Insight, Stats } from './types'

export function Logo() {
  return (
    <svg width="30" height="34" viewBox="0 0 32 36" fill="none" aria-hidden="true">
      <path fill="var(--brand)" d="M16 1 30 6v9c0 9-5.5 15.2-14 20C7.5 30.2 2 24 2 15V6z" />
      <path stroke="white" strokeWidth="2.1" d="m10 19 6-9 6 9-6 6z" />
      {[
        [10, 19],
        [16, 10],
        [22, 19],
        [16, 25],
      ].map(([x, y]) => (
        <circle key={x + '-' + y} cx={x} cy={y} r="2.5" fill="white" />
      ))}
    </svg>
  )
}
export function Chart({
  stats,
  minutes,
  bars,
  toggle,
  clock24,
  running,
  onPick,
}: {
  stats: Stats
  minutes: number
  bars: boolean
  toggle: (v: boolean) => void
  clock24: boolean
  running: boolean
  onPick: (ts: number) => void
}) {
  const Plot = bars ? BarChart : AreaChart
  const width = minutes * 2
  const unit = width < 60 ? width + ' seconds' : width === 60 ? 'minute' : '2 minutes'
  return (
    <section className="card chart">
      <div className="cardhead">
        <div>
          <h2>
            Threat analytics{' '}
            {running && (
              <span className="live">
                <i />
                Live
              </span>
            )}
          </h2>
          <p>Detections per {unit}</p>
        </div>
        <div className="switch">
          <button aria-label="Line chart" aria-pressed={!bars} onClick={() => toggle(false)}>
            <ChartSpline size={17} />
          </button>
          <button aria-label="Bar chart" aria-pressed={bars} onClick={() => toggle(true)}>
            <ChartColumn size={17} />
          </button>
        </div>
      </div>
      <div className="plot">
        <ResponsiveContainer
          width="100%"
          height="100%"
          minWidth={0}
          initialDimension={{ width: 320, height: 180 }}
        >
          <Plot
            data={stats.series}
            margin={{ top: 8, bottom: 0, left: -26, right: 15 }}
            onClick={(e) => {
              if (e.activeLabel !== undefined) onPick(Number(e.activeLabel))
            }}
          >
            <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 5" vertical={false} />
            <XAxis
              dataKey="ts"
              axisLine={false}
              tickLine={false}
              tickMargin={11}
              minTickGap={25}
              tickFormatter={(ts) => clock(ts, clock24, minutes > 5)}
              tick={{ fontSize: 11, fill: 'var(--chart-axis)' }}
              interval="preserveStartEnd"
            />
            <YAxis
              allowDecimals={false}
              axisLine={false}
              tickLine={false}
              tickMargin={10}
              tick={{ fontSize: 11, fill: 'var(--chart-axis)' }}
            />
            <Tooltip
              cursor={
                bars
                  ? { fill: 'var(--action-tint)' }
                  : { stroke: 'var(--chart-axis)', strokeDasharray: '4 4' }
              }
              isAnimationActive={false}
              content={({ active, payload, label }) =>
                active && payload?.length ? (
                  <div className="charttip">
                    <span>
                      {clock(Number(label) - width, clock24)} – {clock(Number(label), clock24)}
                    </span>
                    <b>{payload[0].value} detections</b>
                    <small>Click to see alerts</small>
                  </div>
                ) : null
              }
            />
            {bars ? (
              <Bar
                dataKey="Total"
                fill="var(--chart-line)"
                radius={[1, 1, 0, 0]}
                isAnimationActive={false}
              />
            ) : (
              <Area
                dataKey="Total"
                type="linear"
                fill="var(--chart-line)"
                fillOpacity={0.1}
                stroke="var(--chart-line)"
                strokeWidth={2}
                isAnimationActive={false}
                activeDot={{ r: 4, stroke: 'var(--bg)', fill: 'var(--chart-line)', strokeWidth: 2 }}
              />
            )}
          </Plot>
        </ResponsiveContainer>
      </div>
    </section>
  )
}

export function Insights({ items, filter }: { items: Insight[]; filter: (f: Filters) => void }) {
  return (
    <section className="card insights">
      <div className="cardhead">
        <div>
          <h2>
            <ListChecks size={18} /> Detection summary
          </h2>
          <p>Based on detection rules</p>
        </div>
      </div>
      <div className="insight-list">
        {!items.length && <div className="empty">No matches in this window.</div>}
        {items.map((item) => {
          const Icon = item.severity
            ? ShieldAlert
            : item.title.match(/^([\da-f]+[.:])/i)
              ? Globe2
              : Radar
          return (
            <button key={item.title} onClick={() => filter(item)}>
              <span
                className={
                  'symbol ' + (item.severity ? 'Critical' : Icon === Radar ? 'Total' : 'violet')
                }
              >
                <Icon size={19} />
              </span>
              <span>
                <b>{item.title}</b>
                <small>{item.detail}</small>
              </span>
              <ChevronRight size={16} />
            </button>
          )
        })}
      </div>
    </section>
  )
}

export type Place = { city: string; lon: number; lat: number; count: number }
export function Globe({ places }: { places: Place[] }) {
  const [selected, setSelected] = useState('')
  const focus = places.find((p) => p.city === selected) ?? places[0]
  const projection = useMemo(
    () =>
      geoOrthographic()
        .translate([124, 124])
        .scale(119)
        .rotate([-(focus?.lon ?? 70), -(focus?.lat ?? 20) * 0.65, 0]),
    [focus]
  )
  const project = geoPath(projection)
  return (
    <section className="card globe">
      <div className="cardhead">
        <div>
          <h2>
            <Globe2 size={18} /> Source map
          </h2>
          <p>
            {focus
              ? 'Simulated external sources · Select a city to rotate'
              : 'No location data for this input'}
          </p>
        </div>
      </div>
      <div className="world">
        <svg viewBox="0 0 248 248" role="img" aria-label="Globe showing sample source locations">
          <circle cx="124" cy="124" r="119" fill="var(--inset)" stroke="var(--map-coast)" />
          <path
            d={project(geoGraticule10()) || ''}
            fill="none"
            stroke="var(--map-border)"
            strokeWidth=".45"
          />
          <path
            d={project(land as unknown as GeoJSON.FeatureCollection) || ''}
            fill="var(--map-land)"
            stroke="var(--map-coast)"
            strokeWidth=".4"
          />
          {places.map((p) => {
            const point = project.centroid({ type: 'Point', coordinates: [p.lon, p.lat] })
            if (!Number.isFinite(point[0])) return null
            return (
              <g
                key={p.city}
                transform={`translate(${point})`}
                fill={p === focus ? 'var(--critical)' : 'var(--chart-line)'}
              >
                <circle r={p === focus ? 10 : 7} opacity=".24" />
                <circle r={p === focus ? 4 : 2.7} />
              </g>
            )
          })}
        </svg>
        <div>
          {places.map((p) => (
            <button
              key={p.city}
              className={p === focus ? 'selected' : ''}
              onClick={() => setSelected(p.city)}
            >
              {p.city}
              <b>{p.count}</b>
            </button>
          ))}
        </div>
      </div>
    </section>
  )
}
export function Ranking({ stats, filter }: { stats: Stats; filter: (f: Filters) => void }) {
  return (
    <section className="card ranking">
      <div className="cardhead">
        <div>
          <h2>
            <ScanLine size={18} /> Detection breakdown
          </h2>
          <p>Matches by rule</p>
        </div>
      </div>
      {stats.types.map((t) => (
        <button key={t.name} onClick={() => filter({ query: t.name })}>
          <span>
            {t.name}
            <b>
              {t.count} <ArrowRight size={13} />
            </b>
          </span>
          <div>
            <div style={{ width: (100 * t.count) / stats.types[0].count + '%' }} />
          </div>
        </button>
      ))}
      {!stats.types.length && (
        <div className="empty">
          <Activity /> No matches yet
        </div>
      )}
    </section>
  )
}
