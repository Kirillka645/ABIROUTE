import type { ReactNode } from 'react'
import type { Actions } from '../App'
import { Bridge, formatBytes } from '../lib/bridge'
import { ActivityIcon, GlobeIcon, GridIcon } from './Icons'
import { PingChart } from './PingChart'

type Props = Actions & {
  changeNode: () => void
  testPing: () => void
  showRadar: () => void
  children: ReactNode
}
const targetLabel: Record<string, string> = {
  live: 'Текущая цель',
  manual: 'Выбранная цель',
  recent: 'Недавний сервер',
  preset: 'Адрес из профиля',
}
const ms = (value: number) => (value > 0 ? `${value} мс` : '—')

export function RouteMap({ state, options, run, changeNode, showRadar, testPing, children }: Props) {
  const { routeMetrics: m, activeNode: node, tunnelStats: stats, settings: s } = state
  const active = state.status === 'boosted'
  const delta = m.directPingMs - m.boostedPingMs
  const comparable = active && m.boostedPingMs > 0 && m.directPingMs > 0
  const lost = active && !stats.connected
  const selected = s.pingTargets[state.activeGame.id] || ''
  const caption = comparable
    ? delta === 0
      ? 'Пинг одинаковый'
      : `Через туннель на ${Math.abs(delta)} мс ${delta > 0 ? 'быстрее' : 'медленнее'}`
    : active && state.activeProtocol === 'proxy'
      ? 'Прокси не передаёт ICMP до игры'
      : active && !m.targetServerIp
        ? 'Ждём адрес игрового сервера'
        : m.measuredAt && !(active ? m.boostedPingMs : m.directPingMs)
          ? 'Нет ответа на ICMP'
          : active
            ? 'Сравнение пока недоступно'
            : 'Проверка без туннеля'
  return (
    <>
      <section className="panel spread wrap">
        <div className="grow min-w-0">
          <h2 className="row">
            <i className={'dot ' + (lost || state.busy ? 'pending' : active ? 'live' : '')} />
            {state.busy
              ? 'Подготовка'
              : lost
                ? 'Ожидание связи'
                : active
                  ? 'Маршрут включён'
                  : 'Прямое соединение'}
          </h2>
          <p role="status">
            {lost ? 'Узел пока не подтвердил соединение' : active ? state.activeGame.name : state.statusText}
          </p>
        </div>
        <div className="row wrap">{children}</div>
      </section>
      <section className="panel">
        <div className="spread wrap">
          <h2>Маршрут игры</h2>
          <div className="row wrap">
            <label
              className="row muted small"
              title="Выберите адрес для замеров пинга. Подбор матча выполняет сама игра."
            >
              Цель замера
              <select
                className="target-select"
                value={state.pingChoices.includes(selected) ? selected : ''}
                disabled={state.busy || !state.pingChoices.length}
                onChange={(event) => run(() => Bridge.setPingTarget(event.target.value))}
              >
                <option value="">Автовыбор</option>
                {state.pingChoices.map((ip) => (
                  <option key={ip} value={ip}>
                    {ip} · {state.servers.find((server) => server.ip === ip)?.region || 'Профиль'}
                  </option>
                ))}
              </select>
            </label>
            <button className="link" onClick={changeNode}>
              Выбрать узел ›
            </button>
          </div>
        </div>
        <div className={'route-line ' + (active && !lost ? 'on' : '')}>
          <div>
            <span>
              <GridIcon />
            </span>
            <b>Этот ПК</b>
            <small>Шлюз · {ms(m.routerPingMs)}</small>
          </div>
          <div>
            <span>
              <GlobeIcon />
            </span>
            <b title={node.endpoint}>{node.city || 'Автовыбор'}</b>
            <small>{state.activeProtocolTitle}</small>
          </div>
          <div>
            <span>
              <ActivityIcon />
            </span>
            <b>{targetLabel[m.targetSource] || state.activeGame.shortCode}</b>
            <small>{m.targetServerIp || 'Ждём замер'}</small>
          </div>
        </div>
        <div className="spread wrap small muted border-top">
          <span>
            Подсетей в туннеле · {state.appliedRouteCount}
            {state.deferredRouteCount > 0 && <b className="warn"> · Отложено {state.deferredRouteCount}</b>}
          </span>
          <span>
            ↓ {formatBytes(stats.rxBytes)}　↑ {formatBytes(stats.txBytes)}
          </span>
        </div>
      </section>
      <section className="panel performance">
        <div>
          <h2>Пинг до цели</h2>
          <div className={'ping-number ' + (comparable && delta < 0 ? 'warn' : '')}>
            {ms(active ? m.boostedPingMs : m.directPingMs)}
          </div>
          <p>{caption}</p>
          <div className="row metrics">
            <div>
              <small>Джиттер</small>
              <b>{m.replies > 1 ? `${m.jitterMs} мс` : '—'}</b>
            </div>
            <div>
              <small>Потери ICMP</small>
              <b>{m.replies ? `${m.lossPct}%` : '—'}</b>
            </div>
          </div>
          {!active && (
            <button className="btn compact" disabled={state.busy} onClick={testPing}>
              Проверить пинг
            </button>
          )}
        </div>
        <div className="graph">
          <div className="row wrap small">
            <span className="accent">● Туннель　{ms(m.boostedPingMs)}</span>
            <span className="muted">┄ Напрямую　{ms(m.directPingMs)}</span>
          </div>
          <PingChart samples={state.history} />
        </div>
      </section>
      <div className="row wrap">
        <button
          className="btn"
          aria-pressed={s.raidProtection}
          onClick={() => options({ raidProtection: !s.raidProtection })}
        >
          Защита матча · {s.raidProtection ? 'вкл' : 'выкл'}
        </button>
        <button
          className="btn"
          aria-pressed={s.autoFailover}
          onClick={() => options({ autoFailover: !s.autoFailover })}
        >
          Резервный узел · {s.autoFailover ? 'авто' : 'выкл'}
        </button>
        <button
          className="btn"
          onClick={() => run(() => Bridge.setHighPingFilter(!s.blockHighPing, s.maxPingThresholdMs))}
        >
          Фильтр · {s.blockHighPing ? `${s.maxPingThresholdMs} мс` : 'выкл'}
        </button>
        <button className="link ml-auto" onClick={showRadar}>
          Радар и журнал ›
        </button>
      </div>
    </>
  )
}
