import type { PingSample } from '../types'

const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString('ru-RU')

export function PingChart({ samples }: { samples: PingSample[] }) {
  const values = samples.flatMap((p) => [p.boostedMs, p.directMs]).filter((v) => v > 0)
  if (!values.length)
    return (
      <div className="blank graph-placeholder">
        {samples.length ? 'Нет ответов ICMP для графика' : 'График появится после первого замера'}
      </div>
    )
  const bottom = Math.max(0, Math.floor((Math.min(...values) - 5) / 10) * 10)
  const top = Math.max(bottom + 20, Math.ceil((Math.max(...values) + 5) / 10) * 10)
  const y = (v: number) => 120 - (104 * (v - bottom)) / (top - bottom)
  const x = (i: number) => (samples.length === 1 ? 288 : 56 + (i * 488) / (samples.length - 1))
  return (
    <svg className="ping-chart" viewBox="0 0 560 154" role="img" aria-label="История пинга в миллисекундах">
      {[top, (top + bottom) / 2, bottom].map((v) => (
        <g key={v}>
          <path d={`M52 ${y(v)}H550`} stroke="#303c47" strokeDasharray="3 4" />
          <text x="3" y={y(v) + 4}>
            {v}
          </text>
        </g>
      ))}
      {(['directMs', 'boostedMs'] as const).map((k) => {
        const path = samples
          .map((p, i) => (!p[k] ? '' : `${samples[i - 1]?.[k] ? 'L' : 'M'}${x(i)} ${y(p[k])}`))
          .join(' ')
        const color = k === 'boostedMs' ? 'var(--green)' : '#9aafc8'
        return (
          <g key={k}>
            <path
              d={path}
              stroke={color}
              strokeWidth="2.3"
              strokeDasharray={k === 'directMs' ? '6 4' : undefined}
              fill="none"
              strokeLinejoin="round"
            />
            {samples.map(
              (p, i) =>
                p[k] > 0 && (
                  <circle
                    key={i}
                    cx={x(i)}
                    cy={y(p[k])}
                    r={!samples[i + 1]?.[k] || !samples[i - 1]?.[k] ? 3 : 1.5}
                    fill={color}
                  >
                    <title>
                      {clock(p.ts)} · {p[k]} мс
                    </title>
                  </circle>
                ),
            )}
          </g>
        )
      })}
      <text x="54" y="149">
        {clock(samples[0].ts)}
      </text>
      {samples.length > 1 && (
        <text x="548" y="149" textAnchor="end">
          {clock(samples[samples.length - 1].ts)}
        </text>
      )}
    </svg>
  )
}
